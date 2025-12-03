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
    vsprintf(log_buf, lpFormat, args);
    va_end(args);

    time(&timep);
    p = localtime(&timep);
    fprintf(file, "[%d-%d-%d %d:%d:%d]", (1900 + p->tm_year), (1 + p->tm_mon), p->tm_mday,
                p->tm_hour, p->tm_min, p->tm_sec);
    fprintf(file, "%s\n", log_buf);

error:
    if (file) fclose(file);
    return 0;
}
