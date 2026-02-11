#define _POSIX_C_SOURCE 200809L
#include <time.h>
#include <stdio.h>
#include <stdarg.h>

#include "log.h"

int LOG_ERROR(char *lpFormat, ...)
{
    char log_buf[LOG_BUF_LENGTH] = {0};
    time_t timep;
    struct tm *p;
    va_list args;
    FILE *file = NULL;

    file = fopen(LOG_DEFAULT_PATH, "a");
    if(file == NULL)
        goto error;

    va_start(args, lpFormat);
    vsnprintf(log_buf, sizeof(log_buf), lpFormat, args);
    va_end(args);

    time(&timep);
    struct tm tm_res;
    p = localtime_r(&timep, &tm_res);
    if (p != NULL) {
        fprintf(file, "[%d-%d-%d %d:%d:%d]", (1900 + p->tm_year), (1 + p->tm_mon), p->tm_mday,
                    p->tm_hour, p->tm_min, p->tm_sec);
    }
    fprintf(file, "%s\n", log_buf);

error:
    if (file) fclose(file);
    return 0;
}
