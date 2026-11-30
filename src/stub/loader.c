/*
 * loader.c
 *
 * There will be no imports, no stdlib
 * just does its loading
 */


/* the type definitions */

#include "types.h"


/* the encrypted file */

#include "enc_pe.h"


/* Function prototypes */

pExitProcess fExitProcess;
pVirtualAlloc fVirtualAlloc;
pVirtualFree fVirtualFree;
pCreateThread fCreateThread;
pWaitForSingleObject fWaitForSingleObject;
pLoadLibraryA fLoadLibraryA;
pGetProcAddress fGetProcAddress;


/* Static helpers */

static inline WCHAR AsciiToLower(WCHAR ch)
{
    if (ch >= L'A' && ch <= L'Z')
        return ch + (L'a' - L'A');

    return ch;
}


static inline SIZE_T StrnLen(PCWSTR str, SIZE_T max_len)
{
    if (str == NULL)
        return 0;

    SIZE_T len = 0;
    while (len < max_len && str[len] != L'\0')
        len++;

    return len;
}


static inline PWSTR GetPathFileName(PCWSTR path)
{
    if (path == NULL)
        return NULL;

    PCWSTR last_slash = NULL;
    for (PCWSTR p = path; *p != L'\0'; ++p) {
        if (*p == L'\\' || *p == L'/')
            last_slash = p;
    }

    return (last_slash != NULL) ? (last_slash + 1) : path;
}


static inline BOOL StrCmpW(PCWSTR s1, PCWSTR s2)
{
    if (s1 == NULL || s2 == NULL)
        return s1 == s2;

    while (*s1 != L'\0' && *s2 != L'\0') {
        if (AsciiToLower(*s1) != AsciiToLower(*s2))
            return FALSE;

        s1++;
        s2++;
    }

    return *s1 == *s2;
}



static inline VOID XorDecrypt(PBYTE p, SIZE_T size, PCHAR key, SIZE_T key_len)
{
    for (SIZE_T i = 0; i < size; ++i)
        p[i] = p[i] ^ key[i % key_len];
}


static inline VOID CopyMemory(PVOID dst, const PVOID src, SIZE_T n)
{
    PBYTE d = dst;
    PBYTE s = src;

    while (n--)
        *d++ = *s++;
}


static SIZE_T StrLenA(PCHAR str)
{
    SIZE_T len = 0;
    while (*str != '\0') {
        len++;
        str++;
    }

    return len;
}


static BOOL MemCmpA(PVOID mem1, PVOID mem2, SIZE_T n)
{
    PBYTE p1 = mem1;
    PBYTE p2 = mem2;
    
    while (n--) {
        if (*p1 != *p2)
            return FALSE;
        p1++;
        p2++;
    }

    return TRUE;
}


static VOID DecryptPE(PVOID base, PIMAGE_NT_HEADERS nt)
{
    PBYTE p = base;
    PIMAGE_SECTION_HEADER sc = IMAGE_FIRST_SECTION(nt);

    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        PBYTE section_start = (PBYTE)(p + sc[i].VirtualAddress);
        PBYTE section_name = sc[i].Name;
        DWORD section_size = sc[i].SizeOfRawData;

        PCHAR key = NULL;
        SIZE_T key_len = 0;

        if (MemCmpA(section_name, ".text", 5)) {
            key = text_key;
            key_len = StrLenA(text_key);
        } else if (MemCmpA(section_name, ".data", 5)) {
            key = data_key;
            key_len = StrLenA(data_key);
        } else if (MemCmpA(section_name, ".rdata", 6)) {
            key = rdata_key;
            key_len = StrLenA(rdata_key);
        }

        if (key == NULL || key_len == 0) continue;

        XorDecrypt(section_start, section_size, key, key_len);
    }
}


static VOID DoRelocations(PVOID base, PIMAGE_NT_HEADERS nt)
{
    PBYTE p = base;
    ULONG_PTR delta = (ULONG_PTR)(p - nt->OptionalHeader.ImageBase);

    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
    DWORD sz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;

    if (rva == 0 || sz == 0)
        return;

    PIMAGE_BASE_RELOCATION ibr = (PIMAGE_BASE_RELOCATION)(p + rva);
    while ((PBYTE)ibr < (p + rva + sz) && ibr->SizeOfBlock != 0) {
        PIMAGE_RELOC list = (PIMAGE_RELOC)(ibr + 1);

        while ((PBYTE)list != (PBYTE)ibr + ibr->SizeOfBlock) {
            if (ibr->VirtualAddress + list->Offset < nt->OptionalHeader.SizeOfImage) {
                ULONG_PTR* addr = (ULONG_PTR*)(p + ibr->VirtualAddress + list->Offset);

                switch (list->Type) {
                    case IMAGE_REL_BASED_DIR64:
                        *addr += (ULONG_PTR)delta;
                        break;

                    case IMAGE_REL_BASED_HIGHLOW:
                        *addr += (DWORD)(ULONG_PTR)delta;
                        break;

                    case IMAGE_REL_BASED_HIGH:
                        *addr += HIWORD(delta);
                        break;

                    case IMAGE_REL_BASED_LOW:
                        *addr += LOWORD(delta);
                        break;

                    default:
                        break;
                }
            }

            list++;
        }

        ibr = (PIMAGE_BASE_RELOCATION)list;
    }
}


static VOID DoIAT(PVOID base, PIMAGE_NT_HEADERS nt)
{
    PBYTE p = base;
    
    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    DWORD sz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;

    if (rva == 0 || sz == 0)
        return;

    PIMAGE_IMPORT_DESCRIPTOR imp = (PIMAGE_IMPORT_DESCRIPTOR)(p + rva);

    for (; imp->Name != 0; imp++) {
        PCHAR dll_name = (PCHAR)(p + imp->Name);
        PVOID dll = fLoadLibraryA(dll_name);

        if (dll == NULL)
            continue;

        PIMAGE_THUNK_DATA oft = (PIMAGE_THUNK_DATA)(p + imp->OriginalFirstThunk);
        PIMAGE_THUNK_DATA ft = (PIMAGE_THUNK_DATA)(p + imp->FirstThunk);

        for (; ; oft++, ft++) {
            if (oft->u1.AddressOfData == 0)
                break;

            ULONG_PTR func_addr;

            if (IMAGE_SNAP_BY_ORDINAL(oft->u1.Ordinal)) {
                PCSTR ordinal = (PCSTR)IMAGE_ORDINAL(oft->u1.Ordinal);
                func_addr = fGetProcAddress(dll, ordinal);
            } else {
                PIMAGE_IMPORT_BY_NAME ibyn = (PIMAGE_IMPORT_BY_NAME)(p + oft->u1.AddressOfData);
                func_addr = fGetProcAddress(dll, ibyn->Name);
            }

            if (func_addr == 0)
                return;

            ft->u1.Function = func_addr;
        }
    }
}


static VOID DoDelayImports(PVOID base, PIMAGE_NT_HEADERS nt)
{
    PBYTE p = base;

    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress;
    DWORD sz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].Size;

    if (rva == 0 || sz == 0)
        return;

    PIMAGE_DELAYLOAD_DESCRIPTOR del = (PIMAGE_DELAYLOAD_DESCRIPTOR)(p + rva);
    for (; del->DllNameRVA != 0; del++) {
        PCHAR dll_name = (PCHAR)(p + del->DllNameRVA);
        PVOID dll = fLoadLibraryA(dll_name);

        if (dll == NULL)
            continue;

        PIMAGE_THUNK_DATA oft, ft;
        oft = (PIMAGE_THUNK_DATA)(p + del->ImportNameTableRVA);
        ft = (PIMAGE_THUNK_DATA)(p + del->ImportAddressTableRVA);

        for (; ; oft++, ft++) {
            ULONG_PTR func_addr;

            if (oft->u1.AddressOfData == 0)
                break;

            if (IMAGE_SNAP_BY_ORDINAL(oft->u1.Ordinal)) {
                PCSTR ordinal = (PCSTR)IMAGE_ORDINAL(oft->u1.Ordinal);
                func_addr = fGetProcAddress(dll, ordinal);
            } else {
                PIMAGE_IMPORT_BY_NAME ibyn = (PIMAGE_IMPORT_BY_NAME)(p + oft->u1.AddressOfData);
                func_addr = fGetProcAddress(dll, ibyn->Name);
            }

            ft->u1.Function = func_addr;
        }
    }
}


static VOID ExecuteTLSCallbacks(PVOID base, PIMAGE_NT_HEADERS nt)
{
    PBYTE p = base;

    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
    DWORD sz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size;

    if (rva == 0 || sz == 0)
        return;

    PIMAGE_TLS_DIRECTORY tls = (PIMAGE_TLS_DIRECTORY)(p + rva);
    PIMAGE_TLS_CALLBACK* callbacks = (PIMAGE_TLS_CALLBACK*)tls->AddressOfCallBacks;

    if (callbacks) {
        (*callbacks)(base, DLL_PROCESS_ATTACH, NULL);
        callbacks++;
    }
}


static VOID JumpEP(PVOID base, PIMAGE_NT_HEADERS nt)
{
    PBYTE p = base;
    ULONG_PTR entry = (ULONG_PTR)(p + nt->OptionalHeader.AddressOfEntryPoint);

    PVOID thread = fCreateThread(NULL, 0, (PVOID)entry, NULL, 0, NULL);
    fWaitForSingleObject(thread, (DWORD)-1);
}


static VOID GetNtdllAndKernel32(PVOID* ntdll, PVOID* kernel32)
{
    PPEB peb = CURRENT_PEB();
    PLIST_ENTRY head = &peb->Ldr->InLoadOrderModuleList;
    PLIST_ENTRY entry;

    FOR_EACH_LIST_ENTRY(entry, head) {
        PLDR_DATA_TABLE_ENTRY module = CONTAINING_RECORD(entry,
                LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);

        PWSTR full_name = module->FullDllName.Buffer;
        PWSTR file_name = GetPathFileName(full_name);
        if (StrCmpW(file_name, L"ntdll.dll"))
            *ntdll = module->DllBase;

        if (StrCmpW(file_name, L"kernel32.dll"))
            *kernel32 = module->DllBase;
    }
}


/*
 * Obtain needed functions
 */

static VOID GetFunctions(PVOID ntdll, PVOID kernel32)
{
    (void)ntdll;

    PIMAGE_NT_HEADERS kernel32_nt_headers =
        IMAGE_NT_HEADERS_FROM_BASE(kernel32);

    PBOOLEAN is_forward = FALSE;

    fExitProcess = (pExitProcess)TypesPeFindExportByName(kernel32,
            kernel32_nt_headers, "ExitProcess", is_forward);
    fVirtualAlloc = (pVirtualAlloc)TypesPeFindExportByName(kernel32,
            kernel32_nt_headers, "VirtualAlloc", is_forward);
    fVirtualFree = (pVirtualFree)TypesPeFindExportByName(kernel32,
            kernel32_nt_headers, "VirtualFree", is_forward);
    fCreateThread = (pCreateThread)TypesPeFindExportByName(kernel32,
            kernel32_nt_headers, "CreateThread", is_forward);
    fWaitForSingleObject = (pWaitForSingleObject)TypesPeFindExportByName(kernel32,
            kernel32_nt_headers, "WaitForSingleObject", is_forward);
    fLoadLibraryA = (pLoadLibraryA)TypesPeFindExportByName(kernel32,
            kernel32_nt_headers, "LoadLibraryA", is_forward);
    fGetProcAddress = (pGetProcAddress)TypesPeFindExportByName(kernel32,
            kernel32_nt_headers, "GetProcAddress", is_forward);
}


/*
 * The main function
 */

ULONG FalconMain()
{
    PVOID ntdll = NULL, kernel32 = NULL;
    
    /* Get ntdll.dll and kernel32.dll */
    GetNtdllAndKernel32(&ntdll, &kernel32);

    /* Get needed functions */
    GetFunctions(ntdll, kernel32);

    /* load the encrypted pe into memory */
    PBYTE p = EncryptedPE;
    __asm__ __volatile__ ("nop");
    __asm__ __volatile__ ("nop");
    __asm__ __volatile__ ("nop");
    __asm__ __volatile__ ("nop");
    __asm__ __volatile__ ("nop");
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)p;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(p + dos->e_lfanew);
    PIMAGE_SECTION_HEADER sc = IMAGE_FIRST_SECTION(nt);
    ULONG image_size = nt->OptionalHeader.SizeOfImage;

    PVOID pe_base = fVirtualAlloc(NULL, image_size,
            MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!pe_base)
        return 1;

    CopyMemory(pe_base, p, nt->OptionalHeader.SizeOfHeaders);

    /* load sections */
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (sc[i].SizeOfRawData == 0)
            continue;

        PVOID dest = (PVOID)((PBYTE)pe_base + sc[i].VirtualAddress);
        PVOID src = (PVOID)((PBYTE)p + sc[i].PointerToRawData);
        CopyMemory(dest, src, sc[i].SizeOfRawData);
    }

    /* Decrypt the PE */
    DecryptPE(pe_base, nt);

    /* Perform relocations */
    DoRelocations(pe_base, nt);

    /* Perform IAT */
    DoIAT(pe_base, nt);

    /* Perform Delay Imports */
    DoDelayImports(pe_base, nt);

    /* Execute TLS Callbacks */
    ExecuteTLSCallbacks(pe_base, nt);

    /* Jump to the EP */
    JumpEP(pe_base, nt);

    return 0;
}


/*
 * The entry point of loader
 */

#if defined(_WIN64)

__attribute__((naked, noreturn))
VOID FalconEntry(void)
{
    __asm__(
        "pushq %rbp\n\t"
        "movq %rsp, %rbp\n\t"
        "subq $32, %rsp\n\t"

        /* Call FalconMain() */
        "call FalconMain\n\t"

        /* Pass FalconMain's return value to ExitProcess */
        "movl %eax, %ecx\n\t"

        /* Call through the fExitProcess function pointer */
        "call *fExitProcess(%rip)\n\t"

        "ud2\n\t"
    );
}

#elif defined(_WIN32)

__attribute__((naked, noreturn))
VOID FalconEntry(void)
{
    __asm__(
        "pushl %ebp\n\t"
        "movl %esp, %ebp\n\t"
        "andl $-16, %esp\n\t"

        /* Call FalconMain() */
        "call _FalconMain\n\t"

        /* Align stack and pass FalconMain's return value */
        "subl $12, %esp\n\t"
        "pushl %eax\n\t"

        /* Call through the fExitProcess function pointer */
        "call *_fExitProcess\n\t"

        "ud2\n\t"
    );
}

#else
#error Unsupported architecture
#endif

