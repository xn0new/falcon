#ifndef PE_H
#define PE_H

#include "common.h"


/************************************
 * PE/PE+ types for both (32|64)    *
 *                                  *
 * DOSHDR - the dos header          *
 * FILEHDR - the file header        *
 * DATADIR - the data directory     *
 * SECTHDR - the section header     *
 * OPTHDR32 - the optional header   *
 * OPTHDR64 - the optional header   *
 * NTHDR32 - the nt header          *
 * NTHDR64 - the nt header          *
 * RELOCDIR - the relocation dir    *
 * RELOCENT - the reloc entry       *
 * PE32 - the pe header whole       *
 * PE64 - the pe header whole       *
 ************************************/

typedef struct {
    uint16_t e_magic;
    uint16_t e_cblp;
    uint16_t e_cp;
    uint16_t e_crlc;
    uint16_t e_cpahdr;
    uint16_t e_minalloc;
    uint16_t e_maxalloc;
    uint16_t e_ss;
    uint16_t e_sp;
    uint16_t e_csum;
    uint16_t e_ip;
    uint16_t e_cs;
    uint16_t e_lfarlc;
    uint16_t e_ovno;
    uint16_t e_res[4];
    uint16_t e_oemid;
    uint16_t e_oeminfo;
    uint16_t e_res2[10];
    int32_t e_lfanew;
} DOSHDR;


typedef struct {
    uint16_t machine;
    uint16_t number_of_sections;
    uint32_t time_date_stamp;
    uint32_t pointer_to_symbol_table;
    uint32_t number_of_symbols;
    uint16_t size_of_optional_header;
    uint16_t characteristics;
} FILEHDR;


typedef struct {
    uint32_t virtual_address;
    uint32_t size;
} DATADIR;


typedef struct {
    uint8_t name[8];
    union {
        uint32_t physical_address;
        uint32_t virtual_size;
    } Misc;
    uint32_t virtual_address;
    uint32_t size_of_raw_data;
    uint32_t pointer_to_raw_data;
    uint32_t pointer_to_relocations;
    uint32_t pointer_to_linenumbers;
    uint16_t number_of_relocations;
    uint16_t number_of_linenumbers;
    uint32_t characteristics;
} SECTHDR;


typedef struct {
    uint16_t magic;
    uint8_t major_linker_version, minor_linker_version;
    uint32_t size_of_code;
    uint32_t size_of_initialized_data, size_of_uninitialized_data;
    uint32_t address_of_entry_point;
    uint32_t base_of_code, base_of_data;
    uint32_t image_base;
    uint32_t section_alignment, file_alignment;
    uint16_t major_operating_system_version, minor_operating_system_version;
    uint16_t major_image_version, minor_image_version;
    uint16_t major_subsystem_version, minor_subsystem_version;
    uint32_t win32_version_value;
    uint32_t size_of_image;
    uint32_t size_of_headers;
    uint32_t checksum;
    uint16_t subsystem;
    uint16_t dll_characteristics;
    uint32_t size_of_stack_reserve, size_of_stack_commit;
    uint32_t size_of_heap_reserve, size_of_heap_commit;
    uint32_t loader_flags;
    uint32_t number_of_rva_and_sizes;
    DATADIR data_directory[16];
} OPTHDR32;


typedef struct {
    uint16_t magic;
    uint8_t major_linker_version, minor_linker_version;
    uint32_t size_of_code;
    uint32_t size_of_initialized_data, size_of_uninitialized_data;
    uint32_t address_of_entry_point;
    uint32_t base_of_code;
    uint64_t image_base;
    uint32_t section_alignment, file_alignment;
    uint16_t major_operating_system_version, minor_operating_system_version;
    uint16_t major_image_version, minor_image_version;
    uint16_t major_subsystem_version, minor_subsystem_version;
    uint32_t win32_version_value;
    uint32_t size_of_image;
    uint32_t size_of_headers;
    uint32_t checksum;
    uint16_t subsystem;
    uint16_t dll_characteristics;
    uint64_t size_of_stack_reserve, size_of_stack_commit;
    uint64_t size_of_heap_reserve, size_of_heap_commit;
    uint32_t loader_flags;
    uint32_t number_of_rva_and_sizes;
    DATADIR data_directory[16];
} OPTHDR64;


typedef struct {
    uint32_t signature;
    FILEHDR file_header;
    OPTHDR32 optional_header;
} NTHDR32;


typedef struct {
    uint32_t signature;
    FILEHDR file_header;
    OPTHDR64 optional_header;
} NTHDR64;


typedef struct {
    uint32_t virtual_address;
    uint32_t size_of_block;
} RELOCDIR;


typedef struct {
    uint16_t offset: 12;
    uint16_t type: 4;
} RELOCENT;


typedef struct {
    /* PE specific fields */
    void *base;

    DOSHDR *dos_header;
    NTHDR32 *nt_header;
    SECTHDR *section_headers;

    /* PE extra flags */
    bool has_reloc;
    bool has_tls;
    bool has_imports;
    bool has_delay_imports;
} PE32;


typedef struct {
    /* PE specific fields */
    void *base;

    DOSHDR *dos_header;
    NTHDR64 *nt_header;
    SECTHDR *section_headers;

    /* PE extra flags */
    bool has_reloc;
    bool has_tls;
    bool has_imports;
    bool has_delay_imports;
} PE64;

#endif /* !PE_H */
