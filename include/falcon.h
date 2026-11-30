#ifndef FALCON_H
#define FALCON_H


#include "common.h"
#include "pe.h"


/*
 * falcon_start - start the falcon job
 *
 * @name - name of the pe image
 * @arch - arch of the pe
 *
 * Return: 0 on success, <0 otherwise
 */

int falcon_start(const char *name, int32_t arch);


#endif /* !FALCON_H */
