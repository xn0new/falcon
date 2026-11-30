#include "falcon.h"


static void falcon_banner()
{
    puts("      ___           ___           ___       ___           ___           ___     ");
    puts("     /\\  \\         /\\  \\         /\\__\\     /\\  \\         /\\  \\         /\\__\\    ");
    puts("    /::\\  \\       /::\\  \\       /:/  /    /::\\  \\       /::\\  \\       /::|  |   ");
    puts("   /:/\\:\\  \\     /:/\\:\\  \\     /:/  /    /:/\\:\\  \\     /:/\\:\\  \\     /:|:|  |   ");
    puts("  /::\\~\\:\\  \\   /::\\~\\:\\  \\   /:/  /    /:/  \\:\\  \\   /:/  \\:\\  \\   /:/|:|  |__ ");
    puts(" /:/\\:\\ \\:\\__\\ /:/\\:\\ \\:\\__\\ /:/__/    /:/__/ \\:\\__\\ /:/__/ \\:\\__\\ /:/ |:| /\\__\\");
    puts(" \\/__\\:\\ \\/__/ \\/__\\:\/:/  / \\:\\  \\    \\:\\  \\  \\/__/ \\:\\  \\ /:/  / \\/__|:|/:/  /");
    puts("      \\:\\__\\        \\::/  /   \\:\\  \\    \\:\\  \\        \\:\\  /:/  /      |:/:/  / ");
    puts("       \\/__/        /:/  /     \\:\\  \\    \\:\\  \\        \\:\\/:/  /       |::/  /  ");
    puts("                   /:/  /       \\:\\__\\    \\:\\__\\        \\::/  /        /:/  /   ");
    puts("                   \\/__/         \\/__/     \\/__/         \\/__/         \\/__/    ");
    puts("");
    puts("Name: Falcon");
    puts("Author: github.com/xn0new");
    puts("Description: PE file encryptor/loader");
}


static void falcon_help()
{
    falcon_banner();
    puts("falcon [flag] <pe>");
    puts("   -h          Show this message");
    puts("   --x64       Specify the target pe as x64");
    puts("   --x86       Specify the target pe as x86");
}


int main(int argc, char **argv)
{
    int32_t arch = -1;   /* 0: x86, 1: x64 */
    bool help_flag = false;
    const char *pe_name;

    if (argc <= 2) {
        falcon_help();
        return 1;
    } else {
        for (int i = 0; i < argc; ++i) {
            if (strcmp(argv[i], "-h") == 0) {
                help_flag = true;
                break;
            } else if (strcmp(argv[i], "--x64") == 0) {
                arch = 1;
                break;
            } else if (strcmp(argv[i], "--x86") == 0) {
                arch = 0;
                break;
            }
        }

        if (help_flag) {
            falcon_help();
            return 2;
        }

        /* that means, arch parameter could not specified */
        if (arch == -1) {
            ERROR("arch parameter invalid");
            return 3;
        }

        pe_name = argv[argc - 1];
        
        falcon_banner();
        INFO("target pe: %s", pe_name);
        INFO("arch: %s", arch == 1 ? "x64" : "x86");
    }

    /* this is the starting point */
    int rv = falcon_start(pe_name, arch);
    INFO("falcon_start returned %d", rv);

    return rv;
}
