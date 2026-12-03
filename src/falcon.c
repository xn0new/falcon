#include "falcon.h"


/* Some constants for PE */

static const uint16_t MZ_MAGIC = 0x5A4D;
static const uint16_t MACHINE_X86 = 0x014C;
static const uint16_t MACHINE_X64 = 0x8664;
static const uint16_t IMAGE_DLL = 0x2000;
static const uint32_t RELOCATION_ENTRY = 5;
static const uint32_t TLS_ENTRY = 9;
static const uint32_t IMPORT_ENTRY = 1;
static const uint32_t DELAY_IMPORT_ENTRY = 13;


/*******************************************************
 * Static helpers                                      *
 *                                                     *
 * falcon_read_pe - read the pe image to buffer        *
 * falcon_write_pe - write the image to file           *
 * falcon_write_header - write image to header         *
 * falcon_pe_info32 - dump pe info as 32-bit           *
 * falcon_pe_info64 - dump pe info as 64-bit           *
 * falcon_encrypt - encrypt the parts of pe            *
 * falcon_store_key - store the encryption key         *
 * falcon_xor - does xor encryption                    *
 *******************************************************/

static void *falcon_read_pe(const char *name, size_t *size)
{
    int fd = 0;
    void *base = NULL;
    struct stat st;
    size_t file_size;

    fd = open(name, O_RDONLY);
    if (fd == -1) {
        ERROR("could not open the file");
        goto err;
    }

    if (fstat(fd, &st) == -1) {
        ERROR("could not get stat of the file");
        goto err;
    }

    file_size = st.st_size;
    base = malloc(file_size);
    if (!base) {
        ERROR("could not allocate memory");
        goto err;
    }

    ssize_t n = read(fd, base, file_size);
    if (n == -1 || n != file_size) {
        ERROR("could not read the file");
        goto err;
    }

    *size = file_size;
    close(fd);
    return base;

err:
    if (fd)
        close(fd);

    if (base)
        free(base);

    return NULL;
}


static int falcon_write_pe(const char *name, void *base, size_t size)
{
    int fd = 0;

    fd = open(name, O_WRONLY);
    if (fd < 0) {
        ERROR("could not open the file");
        return -1;
    }

    /* don't forget to change the file offset */
    lseek(fd, 0, SEEK_SET);

    ssize_t n = write(fd, base, size);
    if (n == -1 || n != size) {
        ERROR("could not write to file");
        return -2;
    }

    return 0;
}


static int falcon_write_header(void *base, size_t size)
{
    int fd = open(HEADER_PATH, O_WRONLY | O_APPEND, 0666);
    if (fd == -1) {
        ERROR("could not open the header file");
        return -1;
    }

    const char *header_start = "\nUCHAR EncryptedPE[] = {";
    ssize_t n = write(fd, header_start, strlen(header_start));
    if (n == -1 || n != strlen(header_start)) {
        ERROR("could not write to header");
        close(fd);
        return -2;
    }

    uint8_t *p = base;
    for (size_t i = 0; i < size; ++i) {
        char byte[8];

        /* looks ugly I know */
        if (i == size - 1) {
            snprintf(byte, sizeof(byte), "0x%02x", p[i]);

            n = write(fd, byte, strlen(byte));
            if (n == -1 || n != strlen(byte)) {
                ERROR("could not write to header last byte");
                close(fd);
                return -3;
            }

            break;
        }

        snprintf(byte, sizeof(byte), "0x%02x, ", p[i]);

        n = write(fd, byte, strlen(byte));
        if (n == -1 || n != strlen(byte)) {
            ERROR("could not write to header");
            close(fd);
            return -4;
        }
    }

    const char *header_finish = "};\n";
    n = write(fd, header_finish, strlen(header_finish));
    if (n == -1 || n != strlen(header_finish)) {
        ERROR("could not save all bytes into header");
        close(fd);
        return -5;
    }

    char size_of_pe_buffer[32];
    memset(size_of_pe_buffer, 0, sizeof(size_of_pe_buffer));
    snprintf(size_of_pe_buffer, sizeof(size_of_pe_buffer),
            "SIZE_T EncryptedSize = %zu;", size);

    n = write(fd, size_of_pe_buffer, strlen(size_of_pe_buffer));
    if (n == -1 || n != strlen(size_of_pe_buffer)) {
        ERROR("could not save the size of pe");
        close(fd);
        return -6;
    }

    /* again, don't forget to close it :D */
    close(fd);

    return 0;
}


static void falcon_pe_info32(PE32 *pe32)
{
    DOSHDR *dos = pe32->dos_header;
    NTHDR32 *nt = pe32->nt_header;
    SECTHDR *sections = pe32->section_headers;

    /* check the MZ magic */
    if (dos->e_magic != MZ_MAGIC) {
        ERROR("MZ magic is not present");
        return;
    }

    SUCCESS("MZ magic found");

    /* check if the file is really x86 */
    if (nt->file_header.machine != MACHINE_X86) {
        ERROR("Image is not x86");

        /* This must terminate the whole process, because
         * if the arch is not correct, the encryption must 
         * not be completed */
        exit(-1);
        return;
    }

    SUCCESS("Image is x86");

    /* check if it is dll */
    if ((nt->file_header.characteristics & IMAGE_DLL) == IMAGE_DLL) {
        ERROR("Dll images won't be encrypted");
        return;
    }

    SUCCESS("Image is PE");

    /* section parts begin */
    uint32_t section_count = nt->file_header.number_of_sections;
    INFO("total sections: %u", section_count);

    for (uint32_t i = 0; i < section_count; ++i) {
        uint8_t *name = sections[i].name;
        uint32_t virtual_address = sections[i].virtual_address;
        uint32_t virtual_size = sections[i].Misc.virtual_size;
        uint32_t size_of_raw_data = sections[i].size_of_raw_data;
        uint32_t pointer_to_raw_data = sections[i].pointer_to_raw_data;

        INFO("section: %8s, va: 0x%08x, vs: 0x%08x, rs: 0x%08x, fo: 0x%08x",
                name, virtual_address, virtual_size, size_of_raw_data, pointer_to_raw_data);
    }

    /*
     * time to figure out
     * if there is a relocation or not
     */

    DATADIR reloc_dir = nt->optional_header.data_directory[RELOCATION_ENTRY];
    if (reloc_dir.virtual_address == 0 || reloc_dir.size == 0) {
        INFO("It seems there is no relocation");
        pe32->has_reloc = false;
    } else {
        SUCCESS("relocations found");
    }

    /* TLSSSSSSSSS */
    
    DATADIR tls_dir = nt->optional_header.data_directory[TLS_ENTRY];
    if (tls_dir.virtual_address == 0 || tls_dir.size == 0) {
        INFO("No tls");
        pe32->has_tls = false;
    } else {
        SUCCESS("tls found");
    }


    /* Importss */
    DATADIR import_dir = nt->optional_header.data_directory[IMPORT_ENTRY];
    if (import_dir.virtual_address == 0 || import_dir.size == 0) {
        INFO("no imports");
        pe32->has_imports = false;
    } else {
        SUCCESS("imports found");
    }


    /* delay importsss */
    DATADIR delay_import_dir = nt->optional_header.data_directory[DELAY_IMPORT_ENTRY];
    if (delay_import_dir.virtual_address == 0 || delay_import_dir.size == 0) {
        INFO("no delay imports");
        pe32->has_delay_imports = false;
    } else {
        SUCCESS("delay imports found");
    }
}


static void falcon_pe_info64(PE64 *pe64)
{
    DOSHDR *dos = pe64->dos_header;
    NTHDR64 *nt = pe64->nt_header;
    SECTHDR *sections = pe64->section_headers;

    /* check the MZ magic */
    if (dos->e_magic != MZ_MAGIC) {
        ERROR("MZ magic is not present");
        return;
    }

    SUCCESS("MZ magic found");

    /* check if it is really x64 */
    if (nt->file_header.machine != MACHINE_X64) {
        ERROR("Image is not x64");

        /* This must terminate the whole process, because
         * if the arch is not correct, the encryption must 
         * not be completed */
        exit(-1);
        return;
    }

    SUCCESS("Really x64 :)");

    /* check if it is dll */
    if ((nt->file_header.characteristics & IMAGE_DLL) == IMAGE_DLL) {
        ERROR("Dll images won't be encrypted");
        return;
    }

    SUCCESS("Image is PE");

    /* section parts begin */
    uint32_t section_count = nt->file_header.number_of_sections;
    INFO("total sections: %u", section_count);

    for (uint32_t i = 0; i < section_count; ++i) {
        uint8_t *name = sections[i].name;
        uint32_t virtual_address = sections[i].virtual_address;
        uint32_t virtual_size = sections[i].Misc.virtual_size;
        uint32_t size_of_raw_data = sections[i].size_of_raw_data;
        uint32_t pointer_to_raw_data = sections[i].pointer_to_raw_data;

        INFO("section: %8s, va: 0x%08x, vs: 0x%08x, rs: 0x%08x, fo: 0x%08x",
                name, virtual_address, virtual_size, size_of_raw_data, pointer_to_raw_data);
    }


    /*
     * time to figure out
     * if there is a relocation or not
     */

    DATADIR reloc_dir = nt->optional_header.data_directory[RELOCATION_ENTRY];
    if (reloc_dir.virtual_address == 0 || reloc_dir.size == 0) {
        INFO("It seems there is no relocation");
        pe64->has_reloc = false;
    } else {
        SUCCESS("relocations found");
    }

    /* TLSSSSSSSSS */
    
    DATADIR tls_dir = nt->optional_header.data_directory[TLS_ENTRY];
    if (tls_dir.virtual_address == 0 || tls_dir.size == 0) {
        INFO("No tls");
        pe64->has_tls = false;
    } else {
        SUCCESS("tls found");
    }


    /* Importss */
    DATADIR import_dir = nt->optional_header.data_directory[IMPORT_ENTRY];
    if (import_dir.virtual_address == 0 || import_dir.size == 0) {
        INFO("no imports");
        pe64->has_imports = false;
    } else {
        SUCCESS("imports found");
    }


    /* delay importsss */
    DATADIR delay_import_dir = nt->optional_header.data_directory[DELAY_IMPORT_ENTRY];
    if (delay_import_dir.virtual_address == 0 || delay_import_dir.size == 0) {
        INFO("no delay imports");
        pe64->has_delay_imports = false;
    } else {
        SUCCESS("delay imports found");
    }
}


static int falcon_encrypt(
        void *base,
        SECTHDR *sections,
        uint16_t section_count,
        int (*encrypt)(uint8_t *, uint8_t *, size_t),
        uint64_t reserved
        )
{
    (void)reserved;

    if (encrypt == NULL)
        return -1;

    for (uint16_t i = 0; i < section_count; ++i) {
        uint8_t *name = sections[i].name;
        uint32_t pointer_to_raw_data = sections[i].pointer_to_raw_data;
        uint32_t size_of_raw_data = sections[i].size_of_raw_data;

        /*
         * for now, encrypt just .text, .data, .rdata
         */
        if (memcmp(name, ".text", 5) == 0 || memcmp(name, ".data", 5) == 0 ||
                memcmp(name, ".rdata", 6) == 0) {
            INFO("section %s is being encrypt", name);

            uint8_t *section_start = RVA2VA(uint8_t *, base, pointer_to_raw_data);
            int rc = encrypt(name, section_start, size_of_raw_data);

            if (rc != 0) {
                ERROR("section %s encryption failed | rc: %d", name, rc);
                return -2;
            }

            SUCCESS("section %s encrypted", name);
        }
    }

    return 0;
}


static int falcon_store_key(uint8_t *name, char *key)
{
    int fd;

    if (access(HEADER_PATH, W_OK) != F_OK) {
        fd = open(HEADER_PATH, O_WRONLY | O_APPEND | O_CREAT, 0666);
        if (fd == -1) {
            ERROR("could not open the header file");
            return -1;
        }
    } else {
        fd = open(HEADER_PATH, O_WRONLY | O_APPEND, 0666);
        if (fd == -1) {
            ERROR("could not open the header file");
            return -2;
        }
    }

    char buffer[64];
    memset(buffer, 0, sizeof(buffer));

    snprintf(buffer, sizeof(buffer), "CHAR %s_key[] = \"%s\";\n", &name[1], key);

    ssize_t n = write(fd, buffer, strlen(buffer));
    if (n == -1 || n != strlen(buffer)) {
        ERROR("could not write to header file");
        close(fd);
        return -2;
    }

    close(fd);

    return 0;
}


static int falcon_xor(uint8_t *sect_name, uint8_t *p, size_t n)
{
    char key[32];
    uint32_t key_size = sizeof(key);
    memset(key, 0, key_size);

    char min = 'a', max = 'Z';

    /* key creation */
    srand(time(NULL));
    for (uint32_t i = 0; i < key_size - 1; ++i) {
        char rd_num = (char)(rand() % (max - min + 1) + min);
        key[i] = rd_num;
    }

    key[key_size - 1] = '\0';
    SUCCESS("xor key: %s", key);

    if (falcon_store_key(sect_name, key) < 0) {
        ERROR("could not store the key");
        return -1;
    }

    /* encryption part */
    for (size_t i = 0; i < n; ++i)
        p[i] = p[i] ^ key[i % (key_size - 1)];

    return 0;
}


int falcon_start(const char *name, int32_t arch)
{
    size_t file_size = 0;
    char command_buffer[512];

    void *base = falcon_read_pe(name, &file_size);
    if (!base) {
        ERROR("falcon_read_pe failed");
        return -1;
    }

    SUCCESS("base @%p", base);


    /* really, it begins right here :) */
    if (arch == 1) {
        PE64 pe64;
        memset(&pe64, 0, sizeof(pe64));
        
        pe64.base = base;
        pe64.dos_header = (DOSHDR *)base;
        pe64.nt_header = RVA2VA(NTHDR64 *, base, pe64.dos_header->e_lfanew);
        pe64.section_headers = RVA2VA(SECTHDR *, &pe64.nt_header->optional_header,
                pe64.nt_header->file_header.size_of_optional_header);

        /* by default, they assumed as true */
        pe64.has_reloc = true;
        pe64.has_tls = true;
        pe64.has_imports = true;
        pe64.has_delay_imports = true;

        /* step 1, dump info */
        falcon_pe_info64(&pe64);

        /* pre-step 2, create the enc_pe.h */
        snprintf(command_buffer, sizeof(command_buffer),
                "/usr/bin/rm %s > /dev/null 2>&1 && /usr/bin/touch %s > /dev/null 2>&1",
                HEADER_PATH, HEADER_PATH);
        system(command_buffer);

        /* step 2, encrypt sections */
        if (falcon_encrypt(pe64.base, pe64.section_headers,
                    pe64.nt_header->file_header.number_of_sections, falcon_xor, 0) < 0) {
            ERROR("encryption just failed");
            free(base);
            return -1;
        }

        /* not needed this step */
        /* step 3, write the encrypted image to the file */
        //if (falcon_write_pe(name, pe64.base, file_size) < 0) {
        //    ERROR("could not save the changes");
        //    free(base);
        //    return -2;
        //}

        /* step 4, complete the loader header file */
        if (falcon_write_header(pe64.base, file_size) < 0) {
            ERROR("could not save the changes into header");
            free(base);
            return -3;
        }

        /* step 5, compile the loader */

        memset(command_buffer, 0, sizeof(command_buffer));

        snprintf(command_buffer, sizeof(command_buffer),
                "/usr/bin/make -C %s stub-x64 > /dev/null 2>&1", CWD_PATH);
        system(command_buffer);

        SUCCESS("all changes has been written to file");
    } else if (arch == 0){
        PE32 pe32;
        memset(&pe32, 0, sizeof(pe32));

        pe32.base = base;
        pe32.dos_header = (DOSHDR *)base;
        pe32.nt_header = RVA2VA(NTHDR32 *, base, pe32.dos_header->e_lfanew);
        pe32.section_headers = RVA2VA(SECTHDR *, &pe32.nt_header->optional_header,
                pe32.nt_header->file_header.size_of_optional_header);

        /* by default, they assumed as true */
        pe32.has_reloc = true;
        pe32.has_tls = true;
        pe32.has_imports = true;
        pe32.has_delay_imports = true;

        /* step 1, dump info */
        falcon_pe_info32(&pe32);

        /* pre-step 2, create the enc_pe.h */
        snprintf(command_buffer, sizeof(command_buffer),
                "/usr/bin/rm %s > /dev/null 2>&1 && /usr/bin/touch %s > /dev/null 2>&1",
                HEADER_PATH, HEADER_PATH);
        system(command_buffer);

        /* step 2, encrypt sections */
        if (falcon_encrypt(pe32.base, pe32.section_headers,
                    pe32.nt_header->file_header.number_of_sections, falcon_xor, 0) < 0) {
            ERROR("encryption just failed");
            free(base);
            return -1;
        }

        /* not needed this step */
        /* step 3, write the encrypted image to the file */
        //if (falcon_write_pe(name, pe32.base, file_size) < 0) {
        //    ERROR("could not save the changes");
        //    free(base);
        //    return -2;
        //}

        /* step 4, complete the loader header file */
        if (falcon_write_header(pe32.base, file_size) < 0) {
            ERROR("could not save the changes into header");
            free(base);
            return -3;
        }

        SUCCESS("all changes has been written to file");
        memset(command_buffer, 0, sizeof(command_buffer));

        /* compiling */

        snprintf(command_buffer, sizeof(command_buffer),
                "/usr/bin/make -C %s stub-x86 > /dev/null 2>&1", CWD_PATH);
        system(command_buffer);
    }

    /* don't forget it :) */
    free(base);

    return 0;
}

