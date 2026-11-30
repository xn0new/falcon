#ifndef COMMON_H
#define COMMON_H

#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>


/************************************
 * Logging utilities                *
 *                                  *
 * INFO - info message              *
 * SUCCESS - success message        *
 * ERROR - error message            *
 ************************************/

#define INFO(MSG, ...)                              \
    do {                                            \
        printf("\033[0;34m[*]\033[0m " MSG "\n", ##__VA_ARGS__);     \
        fflush(stdout);                             \
    } while (0)


#define SUCCESS(MSG, ...)                           \
    do {                                            \
        printf("\033[0;32m[+]\033[0m " MSG "\n", ##__VA_ARGS__);     \
        fflush(stdout);                             \
    } while (0)


#define ERROR(MSG, ...)                             \
    do {                                            \
        printf("\033[0;31m[-]\033[0m " MSG "\n", ##__VA_ARGS__);     \
        fflush(stdout);                             \
    } while (0)


/*******************************
 * Calculation helpers         *
 *                             *
 * RVA2VA - rva to va          *
 * VA2RVA - va to rva          *
 *******************************/

#define RVA2VA(TYPE, BASE, VA)  (TYPE)((uintptr_t)(BASE) + (VA))
#define VA2RVA(TYPE, BASE, RVA) (TYPE)((uintptr_t)(BASE) - (RVA))


#endif /* !COMMON_H */

