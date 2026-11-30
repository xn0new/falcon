#ifndef TYPES_H_INCLUDED
#define TYPES_H_INCLUDED

/*
 * Standalone Windows NT type and structure definitions.
 * No Windows SDK headers and no C standard-library headers are required.
 * Intended for MinGW-w64/GCC targets: i686-w64-mingw32 and x86_64-w64-mingw32.
 *
 * IMPORTANT:
 *   PEB/loader/process-parameter structures are undocumented or partially
 *   documented NT internals. Their layouts can change between Windows builds.
 *   The definitions below describe commonly used layouts; validate offsets
 *   against the exact Windows versions you target.
 */

/* ------------------------------------------------------------------------- */
/* Architecture and primitive types                                          */
/* ------------------------------------------------------------------------- */

#if defined(_WIN64) || defined(__x86_64__) || defined(_M_X64)
# define TYPES_ARCH_64 1
# define TYPES_ARCH_32 0
#else
# define TYPES_ARCH_64 0
# define TYPES_ARCH_32 1
#endif

/* Windows uses LLP64: ULONG/DWORD/LONG are 32-bit on both x86 and x64. */
typedef unsigned char       BYTE;
typedef unsigned char       UCHAR;
typedef unsigned char       BOOLEAN;
typedef unsigned short      WORD;
typedef unsigned short      USHORT;
typedef unsigned short      WCHAR;
typedef unsigned int        UINT;
typedef unsigned int        ULONG;
typedef unsigned int        DWORD;
typedef unsigned int        ULONG32;
typedef unsigned long long  ULONGLONG;
typedef unsigned long long  DWORD64;
typedef unsigned long long  ULONG64;
typedef signed char         CHAR;
typedef signed short        SHORT;
typedef signed int          INT;
typedef signed int          LONG;
typedef signed long long    LONGLONG;
typedef signed long long    LONG64;
typedef float               FLOAT;
typedef double              DOUBLE;
typedef void                VOID;

typedef char                CCHAR;
typedef short               CSHORT;
typedef long long           LARGE_INTEGER_QUAD;

#if TYPES_ARCH_64
typedef unsigned long long  ULONG_PTR;
typedef signed long long    LONG_PTR;
typedef unsigned long long  SIZE_T;
typedef signed long long    SSIZE_T;
# define POINTER_SIZE 8
# define POINTER_BITS 64
#else
typedef unsigned int        ULONG_PTR;
typedef signed int          LONG_PTR;
typedef unsigned int        SIZE_T;
typedef signed int          SSIZE_T;
# define POINTER_SIZE 4
# define POINTER_BITS 32
#endif

typedef ULONG_PTR           UINT_PTR;
typedef LONG_PTR            INT_PTR;
typedef ULONG_PTR           DWORD_PTR;
typedef ULONG_PTR           KAFFINITY;
typedef void               *HANDLE;
typedef void               *HMODULE;
typedef void               *HINSTANCE;
typedef void               *HWND;
typedef void               *HKEY;
typedef void               *PVOID;
typedef ULONG_PTR           ULONG_PTR_VALUE;
typedef ULONG_PTR           WPARAM;
typedef LONG_PTR            LPARAM;
typedef LONG_PTR            LRESULT;
typedef int                 BOOL;

typedef BYTE               *PBYTE;
typedef UCHAR              *PUCHAR;
typedef CHAR               *PCHAR;
typedef WCHAR              *PWCHAR;
typedef WCHAR              *PWSTR;
typedef const WCHAR        *PCWSTR;
typedef CHAR               *PSTR;
typedef const CHAR         *PCSTR;
typedef VOID               *LPVOID;
typedef const VOID         *LPCVOID;
typedef ULONG              *PULONG;
typedef DWORD              *PDWORD;
typedef USHORT             *PUSHORT;
typedef BOOLEAN            *PBOOLEAN;
typedef SIZE_T             *PSIZE_T;
typedef HANDLE             *PHANDLE;

#ifndef NULL
# define NULL ((void *)0)
#endif

#ifndef TRUE
# define TRUE 1
#endif
#ifndef FALSE
# define FALSE 0
#endif

/* ------------------------------------------------------------------------- */
/* Common NT structures                                                       */
/* ------------------------------------------------------------------------- */

typedef union _LARGE_INTEGER {
    struct {
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
        LONG HighPart;
        ULONG LowPart;
#else
        ULONG LowPart;
        LONG HighPart;
#endif
    } u;
    LONGLONG QuadPart;
} LARGE_INTEGER, *PLARGE_INTEGER;

typedef union _ULARGE_INTEGER {
    struct {
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
        ULONG HighPart;
        ULONG LowPart;
#else
        ULONG LowPart;
        ULONG HighPart;
#endif
    } u;
    ULONGLONG QuadPart;
} ULARGE_INTEGER, *PULARGE_INTEGER;

typedef struct _LIST_ENTRY {
    struct _LIST_ENTRY *Flink;
    struct _LIST_ENTRY *Blink;
} LIST_ENTRY, *PLIST_ENTRY;

typedef struct _SINGLE_LIST_ENTRY {
    struct _SINGLE_LIST_ENTRY *Next;
} SINGLE_LIST_ENTRY, *PSINGLE_LIST_ENTRY;

typedef struct _UNICODE_STRING {
    USHORT Length;        /* bytes, excluding a terminating NUL */
    USHORT MaximumLength; /* bytes */
    PWSTR  Buffer;
} UNICODE_STRING, *PUNICODE_STRING;

typedef struct _ANSI_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PCHAR  Buffer;
} ANSI_STRING, *PANSI_STRING;

typedef struct _CLIENT_ID {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} CLIENT_ID, *PCLIENT_ID;

typedef struct _CURDIR {
    UNICODE_STRING DosPath;
    HANDLE Handle;
} CURDIR, *PCURDIR;

typedef struct _RTL_DRIVE_LETTER_CURDIR {
    USHORT Flags;
    USHORT Length;
    ULONG  TimeStamp;
    ANSI_STRING DosPath;
} RTL_DRIVE_LETTER_CURDIR, *PRTL_DRIVE_LETTER_CURDIR;

/* ------------------------------------------------------------------------- */
/* Loader structures                                                          */
/* ------------------------------------------------------------------------- */

typedef struct _PEB_LDR_DATA {
    ULONG      Length;
    BOOLEAN    Initialized;
    BYTE       Reserved1[3]; /* alignment before SsHandle */
    HANDLE     SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
    LIST_ENTRY InMemoryOrderModuleList;
    LIST_ENTRY InInitializationOrderModuleList;
} PEB_LDR_DATA, *PPEB_LDR_DATA;

typedef struct _LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY     InLoadOrderLinks;
    LIST_ENTRY     InMemoryOrderLinks;
    LIST_ENTRY     InInitializationOrderLinks;
    PVOID          DllBase;
    PVOID          EntryPoint;
    ULONG          SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;

    /* Commonly present loader bookkeeping fields. */
    ULONG          Flags;
    USHORT         ObsoleteLoadCount;
    USHORT         TlsIndex;
    LIST_ENTRY     HashLinks;
    ULONG          TimeDateStamp;
    PVOID          EntryPointActivationContext;
    PVOID          PatchInformation;

    /* Newer Windows versions may use/add fields beyond this point. */
    LIST_ENTRY     ForwarderLinks;
    LIST_ENTRY     ServiceTagLinks;
    LIST_ENTRY     StaticLinks;
    PVOID          ContextInformation;
    ULONG_PTR      OriginalBase;
    LARGE_INTEGER  LoadTime;
} LDR_DATA_TABLE_ENTRY, *PLDR_DATA_TABLE_ENTRY;

/* Some code uses the historical shorter name. */
typedef LDR_DATA_TABLE_ENTRY LDR_MODULE;
typedef PLDR_DATA_TABLE_ENTRY PLDR_MODULE;

/* ------------------------------------------------------------------------- */
/* Process parameters                                                         */
/* ------------------------------------------------------------------------- */

typedef struct _RTL_USER_PROCESS_PARAMETERS {
    ULONG          MaximumLength;
    ULONG          Length;
    ULONG          Flags;
    ULONG          DebugFlags;
    HANDLE         ConsoleHandle;
    ULONG          ConsoleFlags;
    HANDLE         StandardInput;
    HANDLE         StandardOutput;
    HANDLE         StandardError;
    CURDIR         CurrentDirectory;
    UNICODE_STRING DllPath;
    UNICODE_STRING ImagePathName;
    UNICODE_STRING CommandLine;
    PVOID          Environment;
    ULONG          StartingX;
    ULONG          StartingY;
    ULONG          CountX;
    ULONG          CountY;
    ULONG          CountCharsX;
    ULONG          CountCharsY;
    ULONG          FillAttribute;
    ULONG          WindowFlags;
    ULONG          ShowWindowFlags;
    UNICODE_STRING WindowTitle;
    UNICODE_STRING DesktopInfo;
    UNICODE_STRING ShellInfo;
    UNICODE_STRING RuntimeData;
    RTL_DRIVE_LETTER_CURDIR CurrentDirectories[32];
    ULONG_PTR      EnvironmentSize;
    ULONG_PTR      EnvironmentVersion;
    PVOID          PackageDependencyData;
    ULONG          ProcessGroupId;
    ULONG          LoaderThreads;
    UNICODE_STRING RedirectionDllName;
    UNICODE_STRING HeapPartitionName;
    PVOID          DefaultThreadpoolCpuSetMasks;
    ULONG          DefaultThreadpoolCpuSetMaskCount;
    ULONG          DefaultThreadpoolThreadMaximum;
} RTL_USER_PROCESS_PARAMETERS, *PRTL_USER_PROCESS_PARAMETERS;

/* ------------------------------------------------------------------------- */
/* PEB                                                                        */
/* ------------------------------------------------------------------------- */

typedef struct _PEB {
    BOOLEAN InheritedAddressSpace;
    BOOLEAN ReadImageFileExecOptions;
    BOOLEAN BeingDebugged;
    BOOLEAN BitField;
    HANDLE  Mutant;
    PVOID   ImageBaseAddress;
    PPEB_LDR_DATA Ldr;
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters;
    PVOID   SubSystemData;
    PVOID   ProcessHeap;
    PVOID   FastPebLock;
    PVOID   AtlThunkSListPtr;
    PVOID   IFEOKey;
    ULONG   CrossProcessFlags;
    PVOID   KernelCallbackTable;
    ULONG   SystemReserved;
    ULONG   AtlThunkSListPtr32;
    PVOID   ApiSetMap;
    ULONG   TlsExpansionCounter;
    PVOID   TlsBitmap;
    ULONG   TlsBitmapBits[2];
    PVOID   ReadOnlySharedMemoryBase;
    PVOID   SharedData;
    PVOID   ReadOnlyStaticServerData;
    PVOID   AnsiCodePageData;
    PVOID   OemCodePageData;
    PVOID   UnicodeCaseTableData;
    ULONG   NumberOfProcessors;
    ULONG   NtGlobalFlag;
    LARGE_INTEGER CriticalSectionTimeout;
    SIZE_T  HeapSegmentReserve;
    SIZE_T  HeapSegmentCommit;
    SIZE_T  HeapDeCommitTotalFreeThreshold;
    SIZE_T  HeapDeCommitFreeBlockThreshold;
    ULONG   NumberOfHeaps;
    ULONG   MaximumNumberOfHeaps;
    PVOID   ProcessHeaps;
    PVOID   GdiSharedHandleTable;
    PVOID   ProcessStarterHelper;
    ULONG   GdiDCAttributeList;
    PVOID   LoaderLock;
    ULONG   OSMajorVersion;
    ULONG   OSMinorVersion;
    USHORT  OSBuildNumber;
    USHORT  OSCSDVersion;
    ULONG   OSPlatformId;
    ULONG   ImageSubsystem;
    ULONG   ImageSubsystemMajorVersion;
    ULONG   ImageSubsystemMinorVersion;
    ULONG_PTR ActiveProcessAffinityMask;
    ULONG   GdiHandleBuffer[TYPES_ARCH_64 ? 60 : 34];
} PEB, *PPEB;

/* ------------------------------------------------------------------------- */
/* Portable PE/COFF image definitions (DOS, NT headers, sections, exports)    */
/* ------------------------------------------------------------------------- */

/* PE signatures and constants. */
#define IMAGE_DOS_SIGNATURE                 0x5A4D  /* MZ */
#define IMAGE_NT_SIGNATURE                  0x00004550 /* PE\0\0 */
#define IMAGE_FILE_MACHINE_I386             0x014c
#define IMAGE_FILE_MACHINE_AMD64             0x8664
#define IMAGE_NUMBEROF_DIRECTORY_ENTRIES    16
#define IMAGE_DIRECTORY_ENTRY_EXPORT         0

/* Additional PE data-directory indexes. */
#define IMAGE_DIRECTORY_ENTRY_IMPORT          1
#define IMAGE_DIRECTORY_ENTRY_RESOURCE        2
#define IMAGE_DIRECTORY_ENTRY_EXCEPTION       3
#define IMAGE_DIRECTORY_ENTRY_SECURITY        4
#define IMAGE_DIRECTORY_ENTRY_BASERELOC       5
#define IMAGE_DIRECTORY_ENTRY_DEBUG           6
#define IMAGE_DIRECTORY_ENTRY_ARCHITECTURE    7
#define IMAGE_DIRECTORY_ENTRY_GLOBALPTR       8
#define IMAGE_DIRECTORY_ENTRY_TLS             9
#define IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG    10
#define IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT   11
#define IMAGE_DIRECTORY_ENTRY_IAT            12
#define IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT  13
#define IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR 14

/* Base-relocation types. */
#define IMAGE_REL_BASED_ABSOLUTE  0
#define IMAGE_REL_BASED_HIGH      1
#define IMAGE_REL_BASED_LOW       2
#define IMAGE_REL_BASED_HIGHLOW   3
#define IMAGE_REL_BASED_HIGHADJ   4
#define IMAGE_REL_BASED_DIR64     10

#define IMAGE_REL_BASED_TYPE(Value) \
    ((WORD)(((WORD)(Value) >> 12) & 0x0F))
#define IMAGE_REL_BASED_OFFSET(Value) \
    ((WORD)((WORD)(Value) & 0x0FFF))

/* TLS callback reasons. */
#ifndef DLL_PROCESS_DETACH
# define DLL_PROCESS_DETACH 0
#endif
#ifndef DLL_PROCESS_ATTACH
# define DLL_PROCESS_ATTACH 1
#endif
#ifndef DLL_THREAD_ATTACH
# define DLL_THREAD_ATTACH 2
#endif
#ifndef DLL_THREAD_DETACH
# define DLL_THREAD_DETACH 3
#endif

/* Delay-import descriptor attribute: address fields are RVAs. */
#define IMAGE_DELAYLOAD_ATTRIBUTE_RVA 0x00000001UL
#define IMAGE_SIZEOF_SHORT_NAME              8
#define IMAGE_ORDINAL_FLAG32                 0x80000000U
#define IMAGE_ORDINAL_FLAG64                 0x8000000000000000ULL
#define IMAGE_ORDINAL_MASK                   0xFFFFU

#define IMAGE_FILE_EXECUTABLE_IMAGE          0x0002
#define IMAGE_FILE_DLL                       0x2000
#define IMAGE_NT_OPTIONAL_HDR32_MAGIC        0x010b
#define IMAGE_NT_OPTIONAL_HDR64_MAGIC        0x020b

/* DOS header: fixed 64-byte on-disk structure. */
typedef struct _IMAGE_DOS_HEADER {
    WORD e_magic;
    WORD e_cblp;
    WORD e_cp;
    WORD e_crlc;
    WORD e_cparhdr;
    WORD e_minalloc;
    WORD e_maxalloc;
    WORD e_ss;
    WORD e_sp;
    WORD e_csum;
    WORD e_ip;
    WORD e_cs;
    WORD e_lfarlc;
    WORD e_ovno;
    WORD e_res[4];
    WORD e_oemid;
    WORD e_oeminfo;
    WORD e_res2[10];
    LONG e_lfanew;
} IMAGE_DOS_HEADER, *PIMAGE_DOS_HEADER;

typedef struct _IMAGE_FILE_HEADER {
    WORD  Machine;
    WORD  NumberOfSections;
    DWORD TimeDateStamp;
    DWORD PointerToSymbolTable;
    DWORD NumberOfSymbols;
    WORD  SizeOfOptionalHeader;
    WORD  Characteristics;
} IMAGE_FILE_HEADER, *PIMAGE_FILE_HEADER;

typedef struct _IMAGE_DATA_DIRECTORY {
    DWORD VirtualAddress; /* RVA, not a process pointer */
    DWORD Size;
} IMAGE_DATA_DIRECTORY, *PIMAGE_DATA_DIRECTORY;

typedef struct _IMAGE_OPTIONAL_HEADER32 {
    WORD  Magic;
    BYTE  MajorLinkerVersion;
    BYTE  MinorLinkerVersion;
    DWORD SizeOfCode;
    DWORD SizeOfInitializedData;
    DWORD SizeOfUninitializedData;
    DWORD AddressOfEntryPoint;
    DWORD BaseOfCode;
    DWORD BaseOfData;
    DWORD ImageBase;
    DWORD SectionAlignment;
    DWORD FileAlignment;
    WORD  MajorOperatingSystemVersion;
    WORD  MinorOperatingSystemVersion;
    WORD  MajorImageVersion;
    WORD  MinorImageVersion;
    WORD  MajorSubsystemVersion;
    WORD  MinorSubsystemVersion;
    DWORD Win32VersionValue;
    DWORD SizeOfImage;
    DWORD SizeOfHeaders;
    DWORD CheckSum;
    WORD  Subsystem;
    WORD  DllCharacteristics;
    DWORD SizeOfStackReserve;
    DWORD SizeOfStackCommit;
    DWORD SizeOfHeapReserve;
    DWORD SizeOfHeapCommit;
    DWORD LoaderFlags;
    DWORD NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
} IMAGE_OPTIONAL_HEADER32, *PIMAGE_OPTIONAL_HEADER32;

typedef struct _IMAGE_OPTIONAL_HEADER64 {
    WORD  Magic;
    BYTE  MajorLinkerVersion;
    BYTE  MinorLinkerVersion;
    DWORD SizeOfCode;
    DWORD SizeOfInitializedData;
    DWORD SizeOfUninitializedData;
    DWORD AddressOfEntryPoint;
    DWORD BaseOfCode;
    ULONGLONG ImageBase;
    DWORD SectionAlignment;
    DWORD FileAlignment;
    WORD  MajorOperatingSystemVersion;
    WORD  MinorOperatingSystemVersion;
    WORD  MajorImageVersion;
    WORD  MinorImageVersion;
    WORD  MajorSubsystemVersion;
    WORD  MinorSubsystemVersion;
    DWORD Win32VersionValue;
    DWORD SizeOfImage;
    DWORD SizeOfHeaders;
    DWORD CheckSum;
    WORD  Subsystem;
    WORD  DllCharacteristics;
    ULONGLONG SizeOfStackReserve;
    ULONGLONG SizeOfStackCommit;
    ULONGLONG SizeOfHeapReserve;
    ULONGLONG SizeOfHeapCommit;
    DWORD LoaderFlags;
    DWORD NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
} IMAGE_OPTIONAL_HEADER64, *PIMAGE_OPTIONAL_HEADER64;

typedef struct _IMAGE_NT_HEADERS32 {
    DWORD Signature;
    IMAGE_FILE_HEADER FileHeader;
    IMAGE_OPTIONAL_HEADER32 OptionalHeader;
} IMAGE_NT_HEADERS32, *PIMAGE_NT_HEADERS32;

typedef struct _IMAGE_NT_HEADERS64 {
    DWORD Signature;
    IMAGE_FILE_HEADER FileHeader;
    IMAGE_OPTIONAL_HEADER64 OptionalHeader;
} IMAGE_NT_HEADERS64, *PIMAGE_NT_HEADERS64;

/* Match the target architecture, as Windows SDK IMAGE_NT_HEADERS does. */
#if TYPES_ARCH_64
    typedef IMAGE_OPTIONAL_HEADER64 IMAGE_OPTIONAL_HEADER;
    typedef PIMAGE_OPTIONAL_HEADER64 PIMAGE_OPTIONAL_HEADER;
    typedef IMAGE_NT_HEADERS64 IMAGE_NT_HEADERS;
    typedef PIMAGE_NT_HEADERS64 PIMAGE_NT_HEADERS;
    #define IMAGE_NT_OPTIONAL_HDR_MAGIC IMAGE_NT_OPTIONAL_HDR64_MAGIC
    #define IMAGE_ORDINAL_FLAG IMAGE_ORDINAL_FLAG64
#else
    typedef IMAGE_OPTIONAL_HEADER32 IMAGE_OPTIONAL_HEADER;
    typedef PIMAGE_OPTIONAL_HEADER32 PIMAGE_OPTIONAL_HEADER;
    typedef IMAGE_NT_HEADERS32 IMAGE_NT_HEADERS;
    typedef PIMAGE_NT_HEADERS32 PIMAGE_NT_HEADERS;
    #define IMAGE_NT_OPTIONAL_HDR_MAGIC IMAGE_NT_OPTIONAL_HDR32_MAGIC
    #define IMAGE_ORDINAL_FLAG IMAGE_ORDINAL_FLAG32
#endif

typedef struct _IMAGE_EXPORT_DIRECTORY {
    DWORD Characteristics;
    DWORD TimeDateStamp;
    WORD  MajorVersion;
    WORD  MinorVersion;
    DWORD Name;                    /* RVA of DLL name */
    DWORD Base;                    /* ordinal base */
    DWORD NumberOfFunctions;
    DWORD NumberOfNames;
    DWORD AddressOfFunctions;       /* RVA -> DWORD RVA array */
    DWORD AddressOfNames;           /* RVA -> DWORD RVA array */
    DWORD AddressOfNameOrdinals;    /* RVA -> WORD ordinal-index array */
} IMAGE_EXPORT_DIRECTORY, *PIMAGE_EXPORT_DIRECTORY;

typedef struct _IMAGE_SECTION_HEADER {
    BYTE  Name[IMAGE_SIZEOF_SHORT_NAME];
    union {
        DWORD PhysicalAddress;
        DWORD VirtualSize;
    } Misc;
    DWORD VirtualAddress;
    DWORD SizeOfRawData;
    DWORD PointerToRawData;
    DWORD PointerToRelocations;
    DWORD PointerToLinenumbers;
    WORD  NumberOfRelocations;
    WORD  NumberOfLinenumbers;
    DWORD Characteristics;
} IMAGE_SECTION_HEADER, *PIMAGE_SECTION_HEADER;


/* ------------------------------------------------------------------------- */
/* Imports, IAT, delay imports, bound imports, relocations, and TLS           */
/* ------------------------------------------------------------------------- */

typedef struct _IMAGE_IMPORT_DESCRIPTOR {
    union {
        DWORD Characteristics;
        DWORD OriginalFirstThunk;
    };
    DWORD TimeDateStamp;
    DWORD ForwarderChain;
    DWORD Name;             /* RVA of imported DLL name */
    DWORD FirstThunk;       /* RVA of Import Address Table */
} IMAGE_IMPORT_DESCRIPTOR, *PIMAGE_IMPORT_DESCRIPTOR;

typedef struct _IMAGE_IMPORT_BY_NAME {
    WORD Hint;
    CHAR Name[1];
} IMAGE_IMPORT_BY_NAME, *PIMAGE_IMPORT_BY_NAME;

typedef struct _IMAGE_THUNK_DATA32 {
    union {
        DWORD ForwarderString;
        DWORD Function;
        DWORD Ordinal;
        DWORD AddressOfData;
    } u1;
} IMAGE_THUNK_DATA32, *PIMAGE_THUNK_DATA32;

typedef struct _IMAGE_THUNK_DATA64 {
    union {
        ULONGLONG ForwarderString;
        ULONGLONG Function;
        ULONGLONG Ordinal;
        ULONGLONG AddressOfData;
    } u1;
} IMAGE_THUNK_DATA64, *PIMAGE_THUNK_DATA64;

#if TYPES_ARCH_64
    typedef IMAGE_THUNK_DATA64 IMAGE_THUNK_DATA;
    typedef PIMAGE_THUNK_DATA64 PIMAGE_THUNK_DATA;
    #define IMAGE_ORDINAL_FLAG_EX IMAGE_ORDINAL_FLAG64
#else
    typedef IMAGE_THUNK_DATA32 IMAGE_THUNK_DATA;
    typedef PIMAGE_THUNK_DATA32 PIMAGE_THUNK_DATA;
    #define IMAGE_ORDINAL_FLAG_EX IMAGE_ORDINAL_FLAG32
#endif

#define IMAGE_SNAP_BY_ORDINAL32(Value) \
    ((((DWORD)(Value)) & IMAGE_ORDINAL_FLAG32) != 0)
#define IMAGE_SNAP_BY_ORDINAL64(Value) \
    ((((ULONGLONG)(Value)) & IMAGE_ORDINAL_FLAG64) != 0)
#define IMAGE_THUNK_IS_ORDINAL(Thunk) \
    ((((ULONG_PTR)(Thunk)->u1.Ordinal) & \
      (ULONG_PTR)IMAGE_ORDINAL_FLAG_EX) != 0)
#define IMAGE_THUNK_ORDINAL(Thunk) \
    ((WORD)((ULONG_PTR)(Thunk)->u1.Ordinal & IMAGE_ORDINAL_MASK))
#define IMAGE_THUNK_IMPORT_BY_NAME(ImageBase, Thunk) \
    IMAGE_RVA_TO_VA(PIMAGE_IMPORT_BY_NAME, (ImageBase), \
                    (Thunk)->u1.AddressOfData)

typedef struct _IMAGE_DELAYLOAD_DESCRIPTOR {
    DWORD Attributes;
    DWORD DllNameRVA;
    DWORD ModuleHandleRVA;
    DWORD ImportAddressTableRVA;
    DWORD ImportNameTableRVA;
    DWORD BoundImportAddressTableRVA;
    DWORD UnloadInformationTableRVA;
    DWORD TimeDateStamp;
} IMAGE_DELAYLOAD_DESCRIPTOR, *PIMAGE_DELAYLOAD_DESCRIPTOR;

#define IMAGE_DELAYLOAD_DESCRIPTOR_USES_RVA(Descriptor) \
    ((((Descriptor)->Attributes) & IMAGE_DELAYLOAD_ATTRIBUTE_RVA) != 0)

typedef struct _IMAGE_BOUND_IMPORT_DESCRIPTOR {
    DWORD TimeDateStamp;
    WORD OffsetModuleName;
    WORD NumberOfModuleForwarderRefs;
} IMAGE_BOUND_IMPORT_DESCRIPTOR, *PIMAGE_BOUND_IMPORT_DESCRIPTOR;

typedef struct _IMAGE_BOUND_FORWARDER_REF {
    DWORD TimeDateStamp;
    WORD OffsetModuleName;
    WORD Reserved;
} IMAGE_BOUND_FORWARDER_REF, *PIMAGE_BOUND_FORWARDER_REF;

typedef struct _IMAGE_RELOC {
    WORD Offset: 12;
    WORD Type: 4;
} IMAGE_RELOC, *PIMAGE_RELOC;

typedef struct _IMAGE_BASE_RELOCATION {
    DWORD VirtualAddress;  /* Page RVA */
    DWORD SizeOfBlock;     /* Header plus relocation entries */
} IMAGE_BASE_RELOCATION, *PIMAGE_BASE_RELOCATION;

#define HIWORD(VALUE)   ((WORD)(((DWORD)(VALUE) >> 16) & 0xFFFF))
#define LOWORD(VALUE)   ((WORD)(((DWORD)(VALUE) & 0xFFFF)))

#define IMAGE_BASE_RELOCATION_ENTRY_COUNT(Block) \
    (((Block)->SizeOfBlock >= sizeof(IMAGE_BASE_RELOCATION)) ? \
     (((Block)->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD)) : 0)
#define IMAGE_BASE_RELOCATION_ENTRIES(Block) \
    ((WORD *)((BYTE *)(Block) + sizeof(IMAGE_BASE_RELOCATION)))
#define IMAGE_BASE_RELOCATION_TARGET(ImageBase, Block, Entry) \
    ((PBYTE)(ImageBase) + (Block)->VirtualAddress + \
     IMAGE_REL_BASED_OFFSET(Entry))

typedef struct _IMAGE_TLS_DIRECTORY32 {
    DWORD StartAddressOfRawData; /* VA */
    DWORD EndAddressOfRawData;   /* VA */
    DWORD AddressOfIndex;        /* VA */
    DWORD AddressOfCallBacks;    /* VA */
    DWORD SizeOfZeroFill;
    DWORD Characteristics;
} IMAGE_TLS_DIRECTORY32, *PIMAGE_TLS_DIRECTORY32;

typedef struct _IMAGE_TLS_DIRECTORY64 {
    ULONGLONG StartAddressOfRawData; /* VA */
    ULONGLONG EndAddressOfRawData;   /* VA */
    ULONGLONG AddressOfIndex;        /* VA */
    ULONGLONG AddressOfCallBacks;    /* VA */
    DWORD SizeOfZeroFill;
    DWORD Characteristics;
} IMAGE_TLS_DIRECTORY64, *PIMAGE_TLS_DIRECTORY64;

#if TYPES_ARCH_64
    typedef IMAGE_TLS_DIRECTORY64 IMAGE_TLS_DIRECTORY;
    typedef PIMAGE_TLS_DIRECTORY64 PIMAGE_TLS_DIRECTORY;
#else
    typedef IMAGE_TLS_DIRECTORY32 IMAGE_TLS_DIRECTORY;
    typedef PIMAGE_TLS_DIRECTORY32 PIMAGE_TLS_DIRECTORY;
#endif

#if defined(__i386__) || defined(_M_IX86)
# define TYPES_NTAPI __attribute__((stdcall))
#else
# define TYPES_NTAPI
#endif

typedef VOID (TYPES_NTAPI *PIMAGE_TLS_CALLBACK)(
    PVOID DllHandle,
    DWORD Reason,
    PVOID Reserved
);
typedef PIMAGE_TLS_CALLBACK *PPIMAGE_TLS_CALLBACK;

/*
 * Import descriptors and thunk arrays are zero-terminated. These iteration
 * macros do not perform bounds checking; callers must enforce directory and
 * mapped-image limits before dereferencing entries.
 */
#define IMAGE_FOR_EACH_IMPORT(Descriptor, ImportDirectory) \
    for ((Descriptor) = (ImportDirectory); \
         (Descriptor) && \
         ((Descriptor)->Characteristics != 0 || \
          (Descriptor)->TimeDateStamp != 0 || \
          (Descriptor)->ForwarderChain != 0 || \
          (Descriptor)->Name != 0 || \
          (Descriptor)->FirstThunk != 0); \
         ++(Descriptor))

#define IMAGE_FOR_EACH_THUNK(Thunk) \
    for (; (Thunk) && (Thunk)->u1.AddressOfData != 0; ++(Thunk))

#define IMAGE_FOR_EACH_RELOCATION(Entry, Block, Count) \
    for ((Entry) = IMAGE_BASE_RELOCATION_ENTRIES(Block), \
         (Count) = IMAGE_BASE_RELOCATION_ENTRY_COUNT(Block); \
         (Count) != 0; \
         ++(Entry), --(Count))

/* Convert an RVA to an address in an already mapped image. The caller must
 * validate the RVA and image bounds before dereferencing it. */
#define IMAGE_RVA_TO_VA(type, ImageBase, Rva) \
    ((type)((BYTE *)(ImageBase) + (ULONG_PTR)(Rva)))
#define IMAGE_RVA_TO_PTR(ImageBase, Rva) \
    IMAGE_RVA_TO_VA(PVOID, (ImageBase), (Rva))
#define IMAGE_NT_HEADERS_FROM_BASE(ImageBase) \
    ((PIMAGE_NT_HEADERS)((BYTE *)(ImageBase) + \
      ((PIMAGE_DOS_HEADER)(ImageBase))->e_lfanew))
#define IMAGE_FIRST_SECTION(NtHeaders) \
    ((PIMAGE_SECTION_HEADER)((BYTE *)&(NtHeaders)->OptionalHeader + \
      (NtHeaders)->FileHeader.SizeOfOptionalHeader))
#define IMAGE_DIRECTORY(NtHeaders, Index) \
    ((Index) < (NtHeaders)->OptionalHeader.NumberOfRvaAndSizes ? \
     &(NtHeaders)->OptionalHeader.DataDirectory[(Index)] : \
     (PIMAGE_DATA_DIRECTORY)0)
#define IMAGE_EXPORT_DIRECTORY_FROM_BASE(ImageBase, NtHeaders) \
    ((PIMAGE_EXPORT_DIRECTORY)IMAGE_RVA_TO_PTR((ImageBase), \
      (NtHeaders)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress))
#define IMAGE_SNAP_BY_ORDINAL(Ordinal) \
    ((((ULONG_PTR)(Ordinal)) & (ULONG_PTR)IMAGE_ORDINAL_FLAG) != 0)
#define IMAGE_ORDINAL(Ordinal) \
    ((WORD)((ULONG_PTR)(Ordinal) & IMAGE_ORDINAL_MASK))

/* Tiny no-CRT helpers for looking up exports in a mapped PE image.
 * They do not load modules, resolve forwarded exports, or validate untrusted
 * image memory. Export function entries are RVAs, not absolute addresses. */
static __inline__ int TypesPeStringEqual(const char *a, const char *b)
{
    while (*a && *b && *a == *b) { ++a; ++b; }
    return (int)(BYTE)*a == (int)(BYTE)*b;
}

static __inline__ PVOID TypesPeGetExportByName(PVOID ImageBase,
                                               PIMAGE_EXPORT_DIRECTORY Exports,
                                               DWORD ExportRva, DWORD ExportSize,
                                               const char *Name,
                                               PBOOLEAN IsForwarder)
{
    DWORD i;
    DWORD *name_rvas;
    WORD *name_ordinals;
    DWORD *function_rvas;
    DWORD function_rva;

    if (IsForwarder) *IsForwarder = FALSE;
    if (!ImageBase || !Exports || !Name) return (PVOID)0;

    name_rvas = IMAGE_RVA_TO_VA(DWORD *, ImageBase, Exports->AddressOfNames);
    name_ordinals = IMAGE_RVA_TO_VA(WORD *, ImageBase, Exports->AddressOfNameOrdinals);
    function_rvas = IMAGE_RVA_TO_VA(DWORD *, ImageBase, Exports->AddressOfFunctions);

    for (i = 0; i < Exports->NumberOfNames; ++i) {
        const char *export_name = IMAGE_RVA_TO_VA(const char *, ImageBase, name_rvas[i]);
        WORD function_index;
        if (!TypesPeStringEqual(export_name, Name)) continue;
        function_index = name_ordinals[i];
        if ((DWORD)function_index >= Exports->NumberOfFunctions) return (PVOID)0;
        function_rva = function_rvas[function_index];
        if (function_rva == 0) return (PVOID)0;
        if (function_rva >= ExportRva &&
            (ULONGLONG)function_rva < (ULONGLONG)ExportRva + ExportSize) {
            if (IsForwarder) *IsForwarder = TRUE;
            return IMAGE_RVA_TO_PTR(ImageBase, function_rva); /* forwarder string */
        }
        return IMAGE_RVA_TO_PTR(ImageBase, function_rva);
    }
    return (PVOID)0;
}

static __inline__ PVOID TypesPeGetExportByOrdinal(PVOID ImageBase,
                                                  PIMAGE_EXPORT_DIRECTORY Exports,
                                                  DWORD ExportRva, DWORD ExportSize,
                                                  WORD Ordinal,
                                                  PBOOLEAN IsForwarder)
{
    DWORD index;
    DWORD *function_rvas;
    DWORD function_rva;

    if (IsForwarder) *IsForwarder = FALSE;
    if (!ImageBase || !Exports || (DWORD)Ordinal < Exports->Base) return (PVOID)0;
    index = (DWORD)Ordinal - Exports->Base;
    if (index >= Exports->NumberOfFunctions) return (PVOID)0;

    function_rvas = IMAGE_RVA_TO_VA(DWORD *, ImageBase, Exports->AddressOfFunctions);
    function_rva = function_rvas[index];
    if (function_rva == 0) return (PVOID)0;
    if (function_rva >= ExportRva &&
        (ULONGLONG)function_rva < (ULONGLONG)ExportRva + ExportSize) {
        if (IsForwarder) *IsForwarder = TRUE;
        return IMAGE_RVA_TO_PTR(ImageBase, function_rva);
    }
    return IMAGE_RVA_TO_PTR(ImageBase, function_rva);
}

/* Convenience: locate the export directory from a mapped image's NT headers.
 * NtHeaders must already point to the correct 32- or 64-bit header. */
static __inline__ PIMAGE_EXPORT_DIRECTORY TypesPeGetExportDirectory(
    PVOID ImageBase, PIMAGE_NT_HEADERS NtHeaders)
{
    PIMAGE_DATA_DIRECTORY directory;
    if (!ImageBase || !NtHeaders) return (PIMAGE_EXPORT_DIRECTORY)0;
    directory = IMAGE_DIRECTORY(NtHeaders, IMAGE_DIRECTORY_ENTRY_EXPORT);
    if (!directory || !directory->VirtualAddress || !directory->Size)
        return (PIMAGE_EXPORT_DIRECTORY)0;
    return IMAGE_RVA_TO_VA(PIMAGE_EXPORT_DIRECTORY, ImageBase,
                           directory->VirtualAddress);
}

#define PE_GET_EXPORT_BY_NAME(ImageBase, Exports, ExportRva, ExportSize, Name) \
    TypesPeGetExportByName((ImageBase), (Exports), (ExportRva), (ExportSize), (Name), (PBOOLEAN)0)
#define PE_GET_EXPORT_BY_ORDINAL(ImageBase, Exports, ExportRva, ExportSize, Ordinal) \
    TypesPeGetExportByOrdinal((ImageBase), (Exports), (ExportRva), (ExportSize), (WORD)(Ordinal), (PBOOLEAN)0)

/* Full convenience lookups: NtHeaders must describe this mapped image. */
static __inline__ PVOID TypesPeFindExportByName(PVOID ImageBase,
                                                PIMAGE_NT_HEADERS NtHeaders,
                                                const char *Name,
                                                PBOOLEAN IsForwarder)
{
    PIMAGE_DATA_DIRECTORY directory;
    PIMAGE_EXPORT_DIRECTORY exports;
    if (IsForwarder) *IsForwarder = FALSE;
    if (!ImageBase || !NtHeaders || !Name) return (PVOID)0;
    directory = IMAGE_DIRECTORY(NtHeaders, IMAGE_DIRECTORY_ENTRY_EXPORT);
    if (!directory || !directory->VirtualAddress || !directory->Size)
        return (PVOID)0;
    exports = IMAGE_RVA_TO_VA(PIMAGE_EXPORT_DIRECTORY, ImageBase,
                              directory->VirtualAddress);
    return TypesPeGetExportByName(ImageBase, exports,
                                  directory->VirtualAddress, directory->Size,
                                  Name, IsForwarder);
}

static __inline__ PVOID TypesPeFindExportByOrdinal(PVOID ImageBase,
                                                   PIMAGE_NT_HEADERS NtHeaders,
                                                   WORD Ordinal,
                                                   PBOOLEAN IsForwarder)
{
    PIMAGE_DATA_DIRECTORY directory;
    PIMAGE_EXPORT_DIRECTORY exports;
    if (IsForwarder) *IsForwarder = FALSE;
    if (!ImageBase || !NtHeaders) return (PVOID)0;
    directory = IMAGE_DIRECTORY(NtHeaders, IMAGE_DIRECTORY_ENTRY_EXPORT);
    if (!directory || !directory->VirtualAddress || !directory->Size)
        return (PVOID)0;
    exports = IMAGE_RVA_TO_VA(PIMAGE_EXPORT_DIRECTORY, ImageBase,
                              directory->VirtualAddress);
    return TypesPeGetExportByOrdinal(ImageBase, exports,
                                     directory->VirtualAddress, directory->Size,
                                     Ordinal, IsForwarder);
}

#define PE_FIND_EXPORT_BY_NAME(ImageBase, NtHeaders, Name) \
    TypesPeFindExportByName((ImageBase), (NtHeaders), (Name), (PBOOLEAN)0)
#define PE_FIND_EXPORT_BY_ORDINAL(ImageBase, NtHeaders, Ordinal) \
    TypesPeFindExportByOrdinal((ImageBase), (NtHeaders), (WORD)(Ordinal), (PBOOLEAN)0)


/* ------------------------------------------------------------------------- */
/* PE data-directory accessors                                               */
/* ------------------------------------------------------------------------- */

/*
 * Returns NULL for an absent/empty directory. This checks the declared
 * directory count and fixed array capacity, but not image-memory bounds.
 */
static __inline__ PIMAGE_DATA_DIRECTORY TypesPeGetDirectory(
    PIMAGE_NT_HEADERS NtHeaders,
    DWORD DirectoryIndex)
{
    if (!NtHeaders)
        return (PIMAGE_DATA_DIRECTORY)0;
    if (DirectoryIndex >= IMAGE_NUMBEROF_DIRECTORY_ENTRIES)
        return (PIMAGE_DATA_DIRECTORY)0;
    if (DirectoryIndex >= NtHeaders->OptionalHeader.NumberOfRvaAndSizes)
        return (PIMAGE_DATA_DIRECTORY)0;
    if (!NtHeaders->OptionalHeader.DataDirectory[DirectoryIndex].VirtualAddress ||
        !NtHeaders->OptionalHeader.DataDirectory[DirectoryIndex].Size)
        return (PIMAGE_DATA_DIRECTORY)0;

    return &NtHeaders->OptionalHeader.DataDirectory[DirectoryIndex];
}

#define IMAGE_DIRECTORY_TO_VA(ImageBase, Directory) \
    IMAGE_RVA_TO_PTR((ImageBase), (Directory)->VirtualAddress)

#define IMAGE_GET_DIRECTORY_VA(ImageBase, NtHeaders, Index) \
    (TypesPeGetDirectory((NtHeaders), (Index)) ? \
     IMAGE_DIRECTORY_TO_VA((ImageBase), \
         TypesPeGetDirectory((NtHeaders), (Index))) : (PVOID)0)

#define IMAGE_IMPORT_DIRECTORY(ImageBase, NtHeaders) \
    ((PIMAGE_IMPORT_DESCRIPTOR)IMAGE_GET_DIRECTORY_VA( \
        (ImageBase), (NtHeaders), IMAGE_DIRECTORY_ENTRY_IMPORT))

#define IMAGE_BASERELOC_DIRECTORY(ImageBase, NtHeaders) \
    ((PIMAGE_BASE_RELOCATION)IMAGE_GET_DIRECTORY_VA( \
        (ImageBase), (NtHeaders), IMAGE_DIRECTORY_ENTRY_BASERELOC))

#define IMAGE_DELAY_IMPORT_DIRECTORY(ImageBase, NtHeaders) \
    ((PIMAGE_DELAYLOAD_DESCRIPTOR)IMAGE_GET_DIRECTORY_VA( \
        (ImageBase), (NtHeaders), IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT))

#define IMAGE_TLS_DIRECTORY_FROM_BASE(ImageBase, NtHeaders) \
    ((PIMAGE_TLS_DIRECTORY)IMAGE_GET_DIRECTORY_VA( \
        (ImageBase), (NtHeaders), IMAGE_DIRECTORY_ENTRY_TLS))

#define IMAGE_IAT_DIRECTORY(ImageBase, NtHeaders) \
    IMAGE_GET_DIRECTORY_VA((ImageBase), (NtHeaders), IMAGE_DIRECTORY_ENTRY_IAT)

/* ------------------------------------------------------------------------- */
/* Layout / list helper macros                                                */
/* ------------------------------------------------------------------------- */

#ifndef FIELD_OFFSET
# define FIELD_OFFSET(type, field) __builtin_offsetof(type, field)
#endif

#ifndef CONTAINING_RECORD
# define CONTAINING_RECORD(address, type, field) \
    ((type *)((BYTE *)(address) - FIELD_OFFSET(type, field)))
#endif

#define InitializeListHead(ListHead) do { \
    (ListHead)->Flink = (ListHead);          \
    (ListHead)->Blink = (ListHead);          \
} while (0)

#define IsListEmpty(ListHead) ((ListHead)->Flink == (ListHead))
#define RemoveEntryList(Entry) do {             \
    (Entry)->Blink->Flink = (Entry)->Flink;     \
    (Entry)->Flink->Blink = (Entry)->Blink;     \
} while (0)
#define RemoveHeadList(ListHead) (ListHead)->Flink
#define RemoveTailList(ListHead) (ListHead)->Blink
#define InsertHeadList(ListHead, Entry) do {            \
    PLIST_ENTRY _e = (Entry);                            \
    PLIST_ENTRY _h = (ListHead);                         \
    _e->Flink = _h->Flink;                               \
    _e->Blink = _h;                                      \
    _h->Flink->Blink = _e;                               \
    _h->Flink = _e;                                      \
} while (0)
#define InsertTailList(ListHead, Entry) do {            \
    PLIST_ENTRY _e = (Entry);                            \
    PLIST_ENTRY _h = (ListHead);                         \
    _e->Flink = _h;                                      \
    _e->Blink = _h->Blink;                               \
    _h->Blink->Flink = _e;                               \
    _h->Blink = _e;                                      \
} while (0)

/* Iterate a LIST_ENTRY list. Entry is a PLIST_ENTRY variable. */
#define FOR_EACH_LIST_ENTRY(Entry, Head) \
    for ((Entry) = (Head)->Flink; (Entry) != (Head); (Entry) = (Entry)->Flink)

/* Iterate loader entries through a selected embedded list member. */
#define FOR_EACH_LDR_ENTRY(Entry, Head, Member)                         \
    for (PLIST_ENTRY _link = (Head)->Flink;                              \
         _link != (Head) && (((Entry) = CONTAINING_RECORD(               \
             _link, LDR_DATA_TABLE_ENTRY, Member)), 1);                  \
         _link = _link->Flink)

/* ------------------------------------------------------------------------- */
/* Current PEB helper for GCC/MinGW x86 and x64                               */
/* ------------------------------------------------------------------------- */

#if defined(__GNUC__) && defined(__x86_64__)
static __inline__ PPEB TypesGetCurrentPEB(void)
{
    PPEB peb;
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb));
    return peb;
}
# define CURRENT_PEB() TypesGetCurrentPEB()
#elif defined(__GNUC__) && defined(__i386__)
static __inline__ PPEB TypesGetCurrentPEB(void)
{
    PPEB peb;
    __asm__ __volatile__("movl %%fs:0x30, %0" : "=r"(peb));
    return peb;
}
# define CURRENT_PEB() TypesGetCurrentPEB()
#else
/* No implementation for non-x86 targets or non-GCC compilers. */
# define CURRENT_PEB() ((PPEB)0)
#endif

/* ------------------------------------------------------------------------- */
/* Compile-time layout checks (GCC/Clang)                                     */
/* ------------------------------------------------------------------------- */

#if defined(__GNUC__) || defined(__clang__)
# define TYPES_STATIC_ASSERT(name, expression) \
    typedef char types_static_assert_##name[(expression) ? 1 : -1]
TYPES_STATIC_ASSERT(byte_is_1, sizeof(BYTE) == 1);
TYPES_STATIC_ASSERT(word_is_2, sizeof(WORD) == 2);
TYPES_STATIC_ASSERT(dword_is_4, sizeof(DWORD) == 4);
TYPES_STATIC_ASSERT(pointer_matches_target, sizeof(PVOID) == POINTER_SIZE);
TYPES_STATIC_ASSERT(unicode_string_length_offset,
                    FIELD_OFFSET(UNICODE_STRING, Buffer) == (TYPES_ARCH_64 ? 8 : 4));
TYPES_STATIC_ASSERT(peb_being_debugged_offset,
                    FIELD_OFFSET(PEB, BeingDebugged) == 2);
TYPES_STATIC_ASSERT(peb_image_base_offset,
                    FIELD_OFFSET(PEB, ImageBaseAddress) == (TYPES_ARCH_64 ? 0x10 : 0x08));
TYPES_STATIC_ASSERT(peb_ldr_offset,
                    FIELD_OFFSET(PEB, Ldr) == (TYPES_ARCH_64 ? 0x18 : 0x0C));
TYPES_STATIC_ASSERT(peb_process_parameters_offset,
                    FIELD_OFFSET(PEB, ProcessParameters) == (TYPES_ARCH_64 ? 0x20 : 0x10));
TYPES_STATIC_ASSERT(image_dos_header_size, sizeof(IMAGE_DOS_HEADER) == 64);
TYPES_STATIC_ASSERT(image_file_header_size, sizeof(IMAGE_FILE_HEADER) == 20);
TYPES_STATIC_ASSERT(image_data_directory_size, sizeof(IMAGE_DATA_DIRECTORY) == 8);
TYPES_STATIC_ASSERT(image_export_directory_size, sizeof(IMAGE_EXPORT_DIRECTORY) == 40);
TYPES_STATIC_ASSERT(image_section_header_size, sizeof(IMAGE_SECTION_HEADER) == 40);
TYPES_STATIC_ASSERT(image_optional_header32_size, sizeof(IMAGE_OPTIONAL_HEADER32) == 224);
TYPES_STATIC_ASSERT(image_optional_header64_size, sizeof(IMAGE_OPTIONAL_HEADER64) == 240);
TYPES_STATIC_ASSERT(image_nt_headers32_size, sizeof(IMAGE_NT_HEADERS32) == 248);
TYPES_STATIC_ASSERT(image_nt_headers64_size, sizeof(IMAGE_NT_HEADERS64) == 264);

TYPES_STATIC_ASSERT(image_import_descriptor_size,
                    sizeof(IMAGE_IMPORT_DESCRIPTOR) == 20);
TYPES_STATIC_ASSERT(image_import_by_name_hint_offset,
                    FIELD_OFFSET(IMAGE_IMPORT_BY_NAME, Name) == 2);
TYPES_STATIC_ASSERT(image_thunk_data32_size,
                    sizeof(IMAGE_THUNK_DATA32) == 4);
TYPES_STATIC_ASSERT(image_thunk_data64_size,
                    sizeof(IMAGE_THUNK_DATA64) == 8);
TYPES_STATIC_ASSERT(image_delayload_descriptor_size,
                    sizeof(IMAGE_DELAYLOAD_DESCRIPTOR) == 32);
TYPES_STATIC_ASSERT(image_bound_import_descriptor_size,
                    sizeof(IMAGE_BOUND_IMPORT_DESCRIPTOR) == 8);
TYPES_STATIC_ASSERT(image_bound_forwarder_ref_size,
                    sizeof(IMAGE_BOUND_FORWARDER_REF) == 8);
TYPES_STATIC_ASSERT(image_base_relocation_size,
                    sizeof(IMAGE_BASE_RELOCATION) == 8);
TYPES_STATIC_ASSERT(image_tls_directory32_size,
                    sizeof(IMAGE_TLS_DIRECTORY32) == 24);
TYPES_STATIC_ASSERT(image_tls_directory64_size,
                    sizeof(IMAGE_TLS_DIRECTORY64) == 40);
# undef TYPES_STATIC_ASSERT
#endif


/****************************************/
/* Some needed functions                */
/****************************************/

typedef VOID(__stdcall* pExitProcess)(UINT);
typedef PVOID(__stdcall* pVirtualAlloc)(PVOID, SIZE_T, DWORD, DWORD);
typedef BOOL(__stdcall* pVirtualFree)(PVOID, SIZE_T, DWORD);
typedef PVOID(__stdcall* pCreateThread)(PVOID, SIZE_T, PVOID, PVOID, DWORD, PDWORD);
typedef DWORD(__stdcall* pWaitForSingleObject)(PVOID, DWORD);
typedef PVOID(__stdcall* pLoadLibraryA)(PCSTR);
typedef ULONG_PTR(__stdcall* pGetProcAddress)(PVOID, PCSTR);


/*****************************************/
/* Some flags for functions              */
/*****************************************/

#define MEM_COMMIT              0x00001000
#define MEM_RESERVE             0x00002000

#define PAGE_EXECUTE_READWRITE  0x40


#endif /* TYPES_H_INCLUDED */
