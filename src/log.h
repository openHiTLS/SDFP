#ifndef LOG_H
#define LOG_H

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

# define LOG_BUF_LENGTH 1024
# define LOG_DEFAULT_PATH "./SDFProv.log"

int LOG_ERROR(char *lpFormat, ...);

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // LOG_H
