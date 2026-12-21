import collections
import os
import struct
import sys
import threading
from time import time

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from colorama import Fore
from unicorn import *
from unicorn.x86_const import *

import unipacker
from unipacker.apicalls import WinApiCalls
from unipacker.headers import PE, get_disk_headers, conv_to_class_header, parse_disk_to_header
from unipacker.kernel_structs import TEB, PEB, PEB_LDR_DATA, LIST_ENTRY
from unipacker.pe_structs import SectionHeader, IMAGE_SECTION_HEADER, ImportDescriptor, Import
from unipacker.unpackers import get_unpacker, DEFAULT_YARA_PATH
from unipacker.utils import merge, align, convert_to_string, InvalidPEFile, print_single_disass


class Sample(object):

    def __init__(self, path, yara_path=DEFAULT_YARA_PATH, auto_default_unpacker=True):
        self.path = path
        self.yara_path = yara_path
        self.init_headers()
        self.imports = set()
        self.dllname_to_functionlist = collections.OrderedDict()  # dll_name -> [(name/ordinal, addr), ...]
        self.original_imports = []
        # setup section dict used for custom memory protection
        self.atn = {}  # Dict Address to Name: (StartVAddr, EndVAddr) -> Name
        self.ntp = {}  # Dict Name to Protection Tupel: Name -> (Execute, Read, Write)
        self.allocated_chunks = []
        self.offsets = parse_disk_to_header(path, "Offsets")

        sec_ctr = 0
        sect_names = []
        for s in self.sections:
            if s.Name == "" or s.Name in sect_names:
                s.Name = "sect_" + str(sec_ctr)
                sec_ctr += 1
                # fix_section_names(path, self.offsets["IMAGE_SECTION_HEADER"], self.pe_header.NumberOfSections)
                # TODO Add to unpackers
            sect_names.append(s.Name)

        # self.init_headers()

        self.unpacker, self.yara_matches = get_unpacker(self, auto_default_unpacker)

    def init_headers(self):
        self.headers = get_disk_headers(self)
        self.dos_header = conv_to_class_header(self.headers["_IMAGE_DOS_HEADER"])
        self.pe_header = conv_to_class_header(self.headers["_IMAGE_FILE_HEADER"])
        self.opt_header = conv_to_class_header(self.headers["_IMAGE_OPTIONAL_HEADER"])
        self.sections = conv_to_class_header(self.headers["IMAGE_SECTION_HEADER"])

    def __str__(self):
        return f"Sample: [{self.unpacker.name}] {self.path}"

    @staticmethod
    def get_samples(path, interactive=True):
        if os.path.isdir(path):
            response = None if not interactive else input(
                "Automatically find packer entry and exit points for unknown packers? [Y/n]: ")
            auto_default_unpacker = not response or response.lower().startswith("y")
            for root, dirs, files in os.walk(path):
                for file in files:
                    try:
                        sample = Sample(os.path.join(root, file), auto_default_unpacker=auto_default_unpacker)
                    except InvalidPEFile as e:
                        print(f"Could not initialize {file}: This is not a PE file. "
                              f"Please note that we only support Windows executables at the moment!")
                        continue
                    yield sample
        else:
            try:
                sample = Sample(path, auto_default_unpacker=False)
            except InvalidPEFile as e:
                print(f"Could not initialize {path}: This is not a PE file. "
                      f"Please note that we only support Windows executables at the moment!")
                return
            yield sample


class UnpackerClient(object):

    def emu_started(self):
        pass

    def emu_paused(self):
        pass

    def emu_resumed(self):
        pass

    def emu_done(self):
        pass

    def address_updated(self, address):
        pass


class SimpleClient(UnpackerClient):

    def __init__(self, event):
        super()
        self.event = event

    def emu_paused(self):
        self.event.set()

    def emu_done(self):
        self.event.set()


class UnpackerEngine(object):

    def __init__(self, sample, unpack_path):
        self.sample = sample
        self.unpack_path = unpack_path
        dumper = sample.unpacker.dumper.brokenimport_dump_file = unpack_path + \
            ".unipacker_brokenimport.tmp"
        self.clients = []

        self.emulator_event = threading.Event()
        self.single_instruction = False

        self.breakpoints = set()
        self.mem_breakpoints = []
        self.data_lock = threading.Lock()
        self.single_instruction = False
        self.apicall_handler = None

        self.log_mem_read = False
        self.log_mem_write = False
        self.log_instr = False
        self.log_apicalls = False

        self.sections_read = {}
        self.sections_written = {}
        self.write_targets = []
        self.sections_executed = {}
        self.apicall_counter = {}

        self.start = 0

        self.uc = None
        self.HOOK_ADDR = 0
        self.STACK_ADDR = 0
        self.STACK_SIZE = 0
        self.PEB_BASE = 0
        self.TEB_BASE = 0

        self.disassembler = Cs(CS_ARCH_X86, CS_MODE_32)
        self.disassembler.detail = True

        # SEH dispatch state (see hook_mem_invalid / _seh_dispatch)
        self._seh_trampoline = None
        self._seh_saved_esp = None
        self._seh_fault_eip = None
        self._seh_pending_handler = None
        self._seh_pending_esp = None

        self.init_uc()

    def register_client(self, client):
        self.clients += [client]

    def pause(self):
        for client in self.clients:
            client.emu_paused()
        self.emulator_event.clear()
        self.emulator_event.wait()

    def stop(self):
        self.uc.emu_stop()
        self.emulator_event.set()

    def stopped(self):
        for client in self.clients:
            client.emu_done()

    def resume(self, single_instruction=False):
        self.single_instruction = single_instruction
        for client in self.clients:
            client.emu_resumed()
        self.emulator_event.set()

    def update_address(self, address):
        for client in self.clients:
            client.address_updated(address)

    def getVirtualMemorySize(self):
        sections = self.sample.sections
        min_offset = sys.maxsize
        total_size = 0
        for sec in sections:
            if sec.VirtualAddress < min_offset:
                min_offset = sec.VirtualAddress
            total_size += sec.VirtualSize
        total_size += min_offset

        return total_size

    def entrypoint(self, pe):
        return pe.OPTIONAL_HEADER.AddressOfEntryPoint + pe.OPTIONAL_HEADER.ImageBase

    def hook_code(self, uc, address, size, user_data):
        if self._seh_trampoline is not None and address == self._seh_trampoline:
            self._seh_finish_dispatch(uc)
            return

        self.update_address(address)
        self.emulator_event.wait()

        with self.data_lock:
            breakpoint_hit = address in self.breakpoints
        if breakpoint_hit:
            print(f"{Fore.LIGHTRED_EX}Breakpoint hit!{Fore.RESET}")
            self.pause()
        if address == self.sample.unpacker.endaddr:
            print(f"{Fore.LIGHTRED_EX}End address hit! Unpacking should be done{Fore.RESET}")
            self.sample.unpacker.dump(uc, self.apicall_handler, self.sample, self.unpack_path)
            self.pause()

        if self.sample.unpacker.write_execute_control and address not in self.apicall_handler.hooks and (
                address < self.HOOK_ADDR or address > self.HOOK_ADDR + 0x1000):
            if any(lower <= address <= upper for (lower, upper) in sorted(self.write_targets)):
                print(f"{Fore.LIGHTRED_EX}Trying to execute at 0x{address:02x}, "
                      f"which has been written to before!{Fore.RESET}")
                self.sample.unpacker.dump(uc, self.apicall_handler, self.sample, self.unpack_path)
                self.pause()

        if self.sample.unpacker.section_hopping_control and address not in self.apicall_handler.hooks and address - 0x7 not in self.apicall_handler.hooks and (
                address < self.HOOK_ADDR or address > self.HOOK_ADDR + 0x1000):  # address-0x7 corresponding RET
            if not self.sample.unpacker.is_allowed(address):
                sec_name = self.sample.unpacker.get_section(address)
                print(f"{Fore.LIGHTRED_EX}Section hopping detected into {sec_name}! "
                      f"Address: 0x{address:02x}{Fore.RESET}")
                self.sample.unpacker.allow(address)
                self.sample.unpacker.dump(uc, self.apicall_handler, self.sample, self.unpack_path)
                self.pause()

        curr_section = self.sample.unpacker.get_section(address)
        if curr_section not in self.sections_executed:
            self.sections_executed[curr_section] = 1
        else:
            self.sections_executed[curr_section] += 1

        if address in self.apicall_handler.hooks:
            esp = uc.reg_read(UC_X86_REG_ESP)
            api_call_name = self.apicall_handler.hooks[address]
            ret, esp = self.apicall_handler.apicall(address, api_call_name, uc, esp, self.log_apicalls)

            if api_call_name not in self.apicall_counter:
                self.apicall_counter[api_call_name] = 1
            else:
                self.apicall_counter[api_call_name] += 1
            if ret is not None:  # might be a void function
                # print("RET: " + str(ret) + " APICALL_NAME: " + api_call_name)
                uc.mem_write(self.HOOK_ADDR, struct.pack("<I", ret))
            uc.reg_write(UC_X86_REG_ESP, esp)
        self.log_instr and print_single_disass(self.disassembler, self.uc, address, size)

        if self.single_instruction:
            self.pause()

    # Method is executed before memory access
    def hook_mem_access(self, uc, access, address, size, value, user_data):
        curr_section = self.sample.unpacker.get_section(address)
        access_type = ""
        if access == UC_MEM_READ:
            access_type = "READ"
            if curr_section not in self.sections_read:
                self.sections_read[curr_section] = 1
            else:
                self.sections_read[curr_section] += 1
            self.log_mem_read and print(">>> Memory is being READ at 0x%x, data size = %u" % (address, size))
        elif access == UC_MEM_WRITE:
            access_type = "WRITE"
            self.write_targets = list(merge(self.write_targets + [(address, address + size)]))
            if curr_section not in self.sections_written:
                self.sections_written[curr_section] = 1
            else:
                self.sections_written[curr_section] += 1
            self.log_mem_write and print(
                ">>> Memory is being WRITTEN at 0x%x, data size = %u, data value = 0x%x" % (address, size, value))
        else:
            for access_name, val in unicorn_const.__dict__.items():
                if val == access and "UC_MEM" in access_name:
                    access_type = access_name[6:]  # remove UC_MEM from the access type
                    print(f"Unexpected mem access type {access_type}, addr: 0x{address:02x}")
        if any(lower <= address <= upper for lower, upper in self.mem_breakpoints):
            print(f"{Fore.LIGHTRED_EX}Memory breakpoint hit! Access {access_type} to 0x{address:02x}{Fore.RESET}")
            self.pause()

    def hook_mem_invalid(self, uc, access, address, size, value, user_data):
        if access in (UC_MEM_WRITE_UNMAPPED, UC_MEM_READ_UNMAPPED) and self._seh_dispatch(uc, access, address):
            # A handler was found and is queued to run (self._seh_pending_handler). Returning True
            # here would ask Unicorn to retry the very same faulting instruction in place, as if the
            # access had now succeeded -- it does not let a hook redirect execution elsewhere by
            # changing EIP/ESP. So: fall through and let the UcError unwind out of emu_start as
            # usual (skip the generic "give up" report below) -- the retry loop in emu() is what
            # actually starts a fresh emu_start at the handler once that exception is caught.
            return
        for access_name, val in unicorn_const.__dict__.items():
            if val == access and "UC_MEM" in access_name:
                print(f"Invalid memory access {access_name}, addr: 0x{address:02x}")
                self.uc.emu_stop()
                return

    # --- Minimal x86 SEH (Structured Exception Handling) dispatch -----------------------------------------
    #
    # Some packers (PECompact in particular; see https://github.com/unipacker/unipacker/issues/1) deliberately
    # trigger a CPU exception (e.g. a write to address 0) as an anti-disassembly/anti-debugging trick, then rely
    # on their own registered SEH handler -- found by walking the thread's exception-registration chain off
    # fs:[0] -- to patch the faulting code in place (commonly with a self-modifying jmp) before resuming.
    # A linear/static disassembler, and this engine's previous behaviour of simply aborting on any unmapped
    # access, both fail identically here: neither ever reaches the handler, so the patch never happens and
    # execution either reads garbage or stops outright.
    #
    # This implements just enough of the real mechanism to cover that case: locate the first handler on the
    # chain, build a real (not fully populated -- see CONTEXT note below) EXCEPTION_RECORD and CONTEXT in a
    # scratch area, point ESP/EIP at the handler with a synthetic return address, and let the handler run as
    # ordinary emulated code. When it returns, its disposition (EAX: 0 = ExceptionContinueExecution, else =
    # ExceptionContinueSearch) decides whether we resume at the original faulting instruction (its own memory
    # writes, including any self-patch, have already taken effect by then) or give up as before.
    #
    # Known limitations (deliberately not pursued further -- see the linked issue before extending this):
    #   - Only the first handler on the chain is tried. ExceptionContinueSearch does not walk to the next one.
    #   - CONTEXT is populated with the live general-purpose registers and EFLAGS only; the floating-point/SSE
    #     area and debug registers are left zeroed. A handler that reads those will not see realistic values.
    #   - Re-entrant faults (an exception while already dispatching one) are not handled and fall back to the
    #     previous abort-and-report behaviour.
    SEH_CONTEXT_SIZE = 0x2CC  # sizeof(CONTEXT) for i386

    def _seh_scratch_addrs(self):
        # Lazily carved out of the already-mapped TEB region (TEB_BASE.. +0x5000), which has headroom past the
        # TEB/PEB structures this engine already writes there. Avoids an extra mem_map call.
        exc_record = self.TEB_BASE + 0x3000
        context = exc_record + 0x20
        trampoline = context + self.SEH_CONTEXT_SIZE
        return exc_record, context, trampoline

    def _seh_dispatch(self, uc, access, fault_address):
        if self._seh_trampoline is not None:
            return False  # already dispatching one; don't re-enter

        fs_base = self.TEB_BASE
        exc_list_head = struct.unpack("<I", uc.mem_read(fs_base, 4))[0]
        if exc_list_head in (0, 0xFFFFFFFF):
            return False  # end of chain / nothing registered -> behave as before

        next_ptr, handler_addr = struct.unpack("<II", uc.mem_read(exc_list_head, 8))

        fault_eip = uc.reg_read(UC_X86_REG_EIP)
        exc_record_addr, context_addr, trampoline_addr = self._seh_scratch_addrs()

        access_code = 1 if access == UC_MEM_WRITE_UNMAPPED else 0
        uc.mem_write(exc_record_addr, struct.pack(
            "<IIIIIII",
            0xC0000005,     # ExceptionCode: STATUS_ACCESS_VIOLATION
            0,              # ExceptionFlags
            0,              # ExceptionRecord (no nested record)
            fault_eip,      # ExceptionAddress
            2,              # NumberParameters
            access_code,    # ExceptionInformation[0]: 0=read, 1=write
            fault_address,  # ExceptionInformation[1]: the address that couldn't be accessed
        ))

        context = bytearray(self.SEH_CONTEXT_SIZE)
        context[0:4] = struct.pack("<I", 0x10007)  # CONTEXT_FULL (CONTROL|INTEGER|SEGMENTS)
        gpr = {
            160: UC_X86_REG_EDI, 164: UC_X86_REG_ESI, 168: UC_X86_REG_EBX, 172: UC_X86_REG_EDX,
            176: UC_X86_REG_ECX, 180: UC_X86_REG_EAX, 184: UC_X86_REG_EBP,
        }
        for off, reg in gpr.items():
            context[off:off + 4] = struct.pack("<I", uc.reg_read(reg))
        context[188:192] = struct.pack("<I", fault_eip)                       # Eip
        context[196:200] = struct.pack("<I", uc.reg_read(UC_X86_REG_EFLAGS))  # EFlags
        context[200:204] = struct.pack("<I", uc.reg_read(UC_X86_REG_ESP))     # Esp
        uc.mem_write(context_addr, bytes(context))

        old_esp = uc.reg_read(UC_X86_REG_ESP)
        new_esp = old_esp - 0x14
        uc.mem_write(new_esp, struct.pack(
            "<IIIII", trampoline_addr, exc_record_addr, exc_list_head, context_addr, 0
        ))

        self._seh_saved_esp = old_esp
        self._seh_fault_eip = fault_eip
        self._seh_trampoline = trampoline_addr

        # EIP/ESP are deliberately NOT written here -- see hook_mem_invalid and emu()'s retry loop.
        self._seh_pending_handler = handler_addr
        self._seh_pending_esp = new_esp
        return True

    def _seh_finish_dispatch(self, uc):
        disposition = uc.reg_read(UC_X86_REG_EAX)
        fault_eip = self._seh_fault_eip
        self._seh_trampoline = None
        self._seh_fault_eip = None
        if disposition == 0:  # ExceptionContinueExecution
            uc.reg_write(UC_X86_REG_ESP, self._seh_saved_esp)
            uc.reg_write(UC_X86_REG_EIP, fault_eip)
        else:
            # ExceptionContinueSearch (or anything else): no further handler is walked in this
            # minimal implementation (see the class-level note). Report it the same way an
            # un-dispatchable fault always has.
            print(f"{Fore.LIGHTRED_EX}SEH handler returned ExceptionContinueSearch "
                  f"(0x{disposition:02x}) for fault at 0x{fault_eip:02x} -- no further handler is "
                  f"tried; stopping.{Fore.RESET}")
            self.uc.emu_stop()

    def emu(self):
        try:
            for client in self.clients:
                client.emu_started()
            self.emulator_event.set()
            self.start = time()
            if self.sample.unpacker.endaddr == sys.maxsize:
                print(f"Emulation starting at {hex(self.sample.unpacker.startaddr)}")
            else:
                print(f"Emulation starting. Bounds: "
                      f"from {hex(self.sample.unpacker.startaddr)} to {hex(self.sample.unpacker.endaddr)}")
            # Start emulation from self.sample.unpacker.startaddr
            start = self.sample.unpacker.startaddr
            while True:
                try:
                    self.uc.emu_start(start, sys.maxsize)
                    break
                except UcError as e:
                    if self._seh_pending_handler is None:
                        raise
                    # A packer-installed SEH handler is ready to run (see _seh_dispatch): emu_start
                    # itself can't be redirected mid-fault (an UNMAPPED-access hook's register writes
                    # are not honoured by the underlying engine on this path), so we let the exception
                    # unwind out of emu_start and simply start a fresh one at the handler instead.
                    # All guest memory/register state is preserved across the two emu_start calls.
                    handler_addr = self._seh_pending_handler
                    handler_esp = self._seh_pending_esp
                    self._seh_pending_handler = None
                    self._seh_pending_esp = None
                    self.uc.reg_write(UC_X86_REG_ESP, handler_esp)
                    self.uc.reg_write(UC_X86_REG_EIP, handler_addr)
                    start = handler_addr
        except UcError as e:
            print(f"Error: {e}")
        finally:
            self.stopped()
            self.emulator_event.clear()

    def setup_processinfo(self):
        self.TEB_BASE = 0x200000
        self.PEB_BASE = self.TEB_BASE + 0x1000
        LDR_PTR = self.PEB_BASE + 0x1000
        LIST_ENTRY_BASE = LDR_PTR + 0x1000

        teb = TEB(
            -1,  # fs:00h
            self.STACK_ADDR + self.STACK_SIZE,  # fs:04h
            self.STACK_ADDR,  # fs:08h
            0,  # fs:0ch
            0,  # fs:10h
            0,  # fs:14h
            self.TEB_BASE,  # fs:18h (teb base)
            0,  # fs:1ch
            0xdeadbeef,  # fs:20h (process id)
            0xdeadbeef,  # fs:24h (current thread id)
            0,  # fs:28h
            0,  # fs:2ch
            self.PEB_BASE,  # fs:3ch (peb base)
        )

        peb = PEB(
            0,
            0,
            0,
            0,
            0xffffffff,
            self.sample.BASE_ADDR,
            LDR_PTR,
        )

        ntdll_entry = LIST_ENTRY(
            LIST_ENTRY_BASE + 12,
            LIST_ENTRY_BASE + 24,
            0x77400000,
        )

        kernelbase_entry = LIST_ENTRY(
            LIST_ENTRY_BASE + 24,
            LIST_ENTRY_BASE + 0,
            0x73D00000,

        )

        kernel32_entry = LIST_ENTRY(
            LIST_ENTRY_BASE + 0,
            LIST_ENTRY_BASE + 12,
            0x755D0000,
        )

        ldr = PEB_LDR_DATA(
            0x30,
            0x1,
            0x0,
            LIST_ENTRY_BASE,
            LIST_ENTRY_BASE + 24,
            LIST_ENTRY_BASE,
            LIST_ENTRY_BASE + 24,
            LIST_ENTRY_BASE,
            LIST_ENTRY_BASE + 24,
        )

        teb_payload = bytes(teb)
        peb_payload = bytes(peb)

        ldr_payload = bytes(ldr)

        ntdll_payload = bytes(ntdll_entry)
        kernelbase_payload = bytes(kernelbase_entry)
        kernel32_payload = bytes(kernel32_entry)

        self.uc.mem_map(self.TEB_BASE, align(0x5000))
        self.uc.mem_write(self.TEB_BASE, teb_payload)
        self.uc.mem_write(self.PEB_BASE, peb_payload)
        self.uc.mem_write(LDR_PTR, ldr_payload)
        self.uc.mem_write(LIST_ENTRY_BASE, ntdll_payload)
        self.uc.mem_write(LIST_ENTRY_BASE + 12, kernelbase_payload)
        self.uc.mem_write(LIST_ENTRY_BASE + 24, kernel32_payload)
        self.uc.windows_tib = self.TEB_BASE

    def load_dll(self, path_dll, start_addr):
        filename = os.path.splitext(os.path.basename(path_dll))[0]
        if not os.path.exists(f"{os.path.dirname(unipacker.__file__)}/DLLs/{filename}.ldll"):
            with open(path_dll, "rb") as f:
                dll = pefile.PE(data=f.read())
            loaded_dll = dll.get_memory_mapped_image(ImageBase=start_addr)
            with open(f"{os.path.dirname(unipacker.__file__)}/DLLs/{filename}.ldll", 'wb') as f:
                f.write(loaded_dll)
            self.uc.mem_map(start_addr, align(len(loaded_dll) + 0x1000))
            self.uc.mem_write(start_addr, loaded_dll)
        else:
            with open(f"{os.path.dirname(unipacker.__file__)}/DLLs/{filename}.ldll", 'rb') as dll:
                loaded_dll = dll.read()
                self.uc.mem_map(start_addr, align((len(loaded_dll) + 0x1000)))
                self.uc.mem_write(start_addr, loaded_dll)

    def init_uc(self):
        with open(self.sample.path, "rb") as f:
            pe = pefile.PE(data=f.read())

        self.sample.BASE_ADDR = pe.OPTIONAL_HEADER.ImageBase  # 0x400000
        self.sample.unpacker.BASE_ADDR = self.sample.BASE_ADDR
        self.sample.virtualmemorysize = self.getVirtualMemorySize()
        # Leave the first page genuinely unmapped, matching real Windows' NULL-page guard -- some packers
        # deliberately write/read through a NULL pointer as an SEH-based anti-disassembly trick (see
        # hook_mem_invalid/_seh_dispatch) and rely on that access actually faulting. With the stack starting
        # at address 0, such a write used to silently succeed into stack memory instead.
        self.STACK_ADDR = 0x1000
        self.STACK_SIZE = 1024 * 1024
        STACK_START = self.STACK_ADDR + self.STACK_SIZE
        # self.sample.unpacker.secs += [{"name": "stack", "vaddr": self.STACK_ADDR, "vsize": self.STACK_SIZE}]
        stack_sec_header = IMAGE_SECTION_HEADER(
            "stack".encode('ascii'),
            self.STACK_SIZE,
            self.STACK_ADDR,
            self.STACK_SIZE,
            0,
            0,
            0,
            0,
            0,
            0,
        )
        self.sample.unpacker.secs.append(SectionHeader(stack_sec_header))
        self.HOOK_ADDR = STACK_START + 0x3000 + 0x1000

        # Start unicorn emulator with x86-32bit architecture
        self.uc = Uc(UC_ARCH_X86, UC_MODE_32)
        if self.sample.unpacker.startaddr is None:
            self.sample.unpacker.startaddr = self.entrypoint(pe)
        self.sample.loaded_image = bytes(pe.get_memory_mapped_image(ImageBase=self.sample.BASE_ADDR))
        self.sample.virtualmemorysize = align(self.sample.virtualmemorysize + 0x10000,
                                              page_size=4096)  # Space possible IAT rebuilding
        self.sample.unpacker.virtualmemorysize = self.sample.virtualmemorysize
        self.uc.mem_map(self.sample.BASE_ADDR, self.sample.virtualmemorysize)
        self.uc.mem_write(self.sample.BASE_ADDR, self.sample.loaded_image)

        self.setup_processinfo()

        # Load DLLs
        self.load_dll(f"{os.path.dirname(unipacker.__file__)}/DLLs/KernelBase.dll", 0x73D00000)
        self.load_dll(f"{os.path.dirname(unipacker.__file__)}/DLLs/kernel32.dll", 0x755D0000)
        self.load_dll(f"{os.path.dirname(unipacker.__file__)}/DLLs/ntdll.dll", 0x77400000)

        # initialize machine registers
        self.uc.mem_map(self.STACK_ADDR, self.STACK_SIZE)
        self.uc.reg_write(UC_X86_REG_ESP, self.STACK_ADDR + int(self.STACK_SIZE / 2))
        self.uc.reg_write(UC_X86_REG_EBP, self.STACK_ADDR + int(self.STACK_SIZE / 2))
        self.uc.mem_write(self.uc.reg_read(UC_X86_REG_ESP) + 0x8, bytes([1]))  # -> PEtite Stack Operations?
        self.uc.reg_write(UC_X86_REG_EAX, self.sample.unpacker.startaddr)
        self.uc.reg_write(UC_X86_REG_EBX, self.PEB_BASE)
        self.uc.reg_write(UC_X86_REG_ECX, self.sample.unpacker.startaddr)
        self.uc.reg_write(UC_X86_REG_EDX, self.sample.unpacker.startaddr)
        self.uc.reg_write(UC_X86_REG_ESI, self.sample.unpacker.startaddr)
        self.uc.reg_write(UC_X86_REG_EDI, self.sample.unpacker.startaddr)
        self.uc.reg_write(UC_X86_REG_EFLAGS, 0x244)

        new_pe = PE(self.uc, self.sample.BASE_ADDR)
        prot_val = lambda x, y: True if x & y != 0 else False
        for s in new_pe.section_list:
            self.sample.atn[(
                s.VirtualAddress + self.sample.BASE_ADDR,
                s.VirtualAddress + self.sample.BASE_ADDR + s.VirtualSize)] = convert_to_string(
                s.Name)
            self.sample.ntp[convert_to_string(s.Name)] = (
                prot_val(s.Characteristics, 0x20000000), prot_val(s.Characteristics, 0x40000000),
                prot_val(s.Characteristics, 0x80000000))

        # for s in pe.sections:
        #    atn[(s.VirtualAddress + self.sample.BASE_ADDR, s.VirtualAddress + self.sample.BASE_ADDR + s.Misc_VirtualSize)] = s.Name
        #    ntp[s.Name] = (s.IMAGE_SCN_MEM_EXECUTE, s.IMAGE_SCN_MEM_READ, s.IMAGE_SCN_MEM_WRITE)

        # init syscall handling and prepare hook memory for return values
        self.apicall_handler = WinApiCalls(self)
        self.uc.mem_map(self.HOOK_ADDR, 0x1000)
        # self.sample.unpacker.secs += [{"name": "hooks", "vaddr": self.HOOK_ADDR, "vsize": 0x1000}]
        hook_sec_header = IMAGE_SECTION_HEADER(
            "hooks".encode('ascii'),
            0x1000,
            self.HOOK_ADDR,
            0x1000,
            0,
            0,
            0,
            0,
            0,
            0,
        )
        self.sample.unpacker.secs.append(SectionHeader(stack_sec_header))

        hexstr = bytes.fromhex('000000008b0425') + struct.pack('<I', self.HOOK_ADDR) + bytes.fromhex(
            'c3')  # mov eax, [HOOK]; ret -> values of syscall are stored in eax
        self.uc.mem_write(self.HOOK_ADDR, hexstr)

        # handle imports
        # TODO Update when custom loader available
        for lib in pe.DIRECTORY_ENTRY_IMPORT:
            descriptor = ImportDescriptor(None, lib.struct.Characteristics, lib.struct.TimeDateStamp,
                                          lib.struct.ForwarderChain, lib.struct.Name, lib.struct.FirstThunk)
            fct_list = []
            for i in lib.imports:
                fct_list.append(i.name)
            imp = Import(descriptor, lib.dll.decode('ascii'), fct_list)
            self.sample.original_imports.append(imp)
            for func in lib.imports:
                func_name = func.name.decode() if func.name is not None else f"no name: 0x{func.address:02x}"
                dll_name = lib.dll.decode() if lib.dll is not None else "-- unknown --"
                self.sample.imports.add(func_name)
                curr_hook_addr = self.apicall_handler.add_hook(self.uc, func_name, dll_name)
                self.uc.mem_write(func.address, struct.pack('<I', curr_hook_addr))

        hdr = PE(self.uc, self.sample.BASE_ADDR)

        # Patch DLLs with hook
        # Hardcoded values used for speed improvement -> Offsets can be calculated with utils.calc_export_offset_of_dll
        self.apicall_handler.add_hook(self.uc, "VirtualProtect", "KernelBase.dll", 0x73D00000 + 0x1089f0)
        self.apicall_handler.add_hook(self.uc, "VirtualAlloc", "KernelBase.dll", 0x73D00000 + 0xd4600)
        self.apicall_handler.add_hook(self.uc, "VirtualFree", "KernelBase.dll", 0x73D00000 + 0xd4ae0)
        self.apicall_handler.add_hook(self.uc, "LoadLibraryA", "KernelBase.dll", 0x73D00000 + 0xf20d0)
        self.apicall_handler.add_hook(self.uc, "GetProcAddress", "KernelBase.dll", 0x73D00000 + 0x102870)

        self.apicall_handler.add_hook(self.uc, "VirtualProtect", "kernel32.dll", 0x755D0000 + 0x16760)
        self.apicall_handler.add_hook(self.uc, "VirtualAlloc", "kernel32.dll", 0x755D0000 + 0x166a0)
        self.apicall_handler.add_hook(self.uc, "VirtualFree", "kernel32.dll", 0x755D0000 + 0x16700)
        self.apicall_handler.add_hook(self.uc, "LoadLibraryA", "kernel32.dll", 0x755D0000 + 0x157b0)
        self.apicall_handler.add_hook(self.uc, "GetProcAddress", "kernel32.dll", 0x755D0000 + 0x14ee0)

        # Add hooks
        self.uc.hook_add(UC_HOOK_CODE, self.hook_code)
        self.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE | UC_HOOK_MEM_FETCH, self.hook_mem_access)
        self.uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED, self.hook_mem_invalid)


if __name__ == '__main__':
    from unipacker.shell import Shell

    Shell()
