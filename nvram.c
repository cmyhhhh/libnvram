#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <mntent.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/types.h>
#include <unistd.h>

/* strdup declaration for systems that need it */
#ifndef HAVE_STRDUP
char *strdup(const char *s) {
    size_t len = strlen(s) + 1;
    char *dst = (char *)malloc(len);
    if (dst) {
        strcpy(dst, s);
    }
    return dst;
}
#define HAVE_STRDUP 1
#endif

/* Define PATH_MAX if not available */
#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#include "alias.h"
#include "nvram.h"
#include "config.h"

/* 加载可能在固件中存在的默认NVRAM配置文件 */
#define NATIVE(a, b)
#define PATH(a)
#define TABLE(a) \
    extern const char *a[] __attribute__((weak));

    NVRAM_DEFAULTS_PATH
#undef TABLE
#undef PATH
#undef NATIVE

/* Simple ARRAY_SIZE macro that works in C99 */
#define ARRAY_SIZE(arr) (sizeof(arr) / sizeof((arr)[0]))

#define PRINT_MSG(fmt, ...) do { if (DEBUG) { fprintf(stderr, "%s: "fmt, __FUNCTION__, ##__VA_ARGS__); } } while (0)

/* 声明dump_key函数 */
void dump_key(const char *key);

/* 声明nvram_clear_defaults函数 */
int nvram_clear_defaults(void);

/* 实现dump_key函数 */
void dump_key(const char *key)
{
    FILE *fp;

    fp = fopen("/MISSING_NVRAMS", "a+");
    if ( fp )
    {
        fprintf(fp, "%s\n", key);
        fclose(fp);
    }
}

/* Global variables */
static int init = 0;
static char temp[BUFFER_SIZE];
/* 全局标志，用于控制是否记录默认键 */
static int recording_defaults = 0;
static FILE *defaults_list_fp = NULL;

int nvram_init(void) {
    PRINT_MSG("%s\n", "Initializing NVRAM...");

    if (init) {
        PRINT_MSG("%s\n", "Early termination!");
        return E_SUCCESS;
    }
    init = 1;

    return nvram_set_default();
}

int nvram_reset(void) {
    PRINT_MSG("%s\n", "Reseting NVRAM...");

    if (nvram_clear() != E_SUCCESS) {
        PRINT_MSG("%s\n", "Unable to clear NVRAM!");
        return E_FAILURE;
    }

    return nvram_set_default();
}

int nvram_clear(void) {
    PRINT_MSG("%s\n", "Clearing NVRAM...");
    int ret = nvram_clear_defaults();
    return ret;
}

int nvram_close(void) {
    PRINT_MSG("%s\n", "Closing NVRAM...");
    return E_SUCCESS;
}

int nvram_list_add(const char *key, const char *val) {
    char *pos;

    PRINT_MSG("%s = %s + %s\n", val, temp, key);

    if (nvram_get_buf(key, temp, BUFFER_SIZE, "nvram_list_add") != E_SUCCESS) {
        return nvram_set(key, val);
    }

    if (!key || !val) {
        return E_FAILURE;
    }

    if (strlen(temp) + 1 + strlen(val) + 1 > BUFFER_SIZE) {
        return E_FAILURE;
    }

    /* This will overwrite the temp buffer, but it is OK */
    if (nvram_list_exist(key, val, LIST_MAGIC) != NULL) {
        return E_SUCCESS;
    }

    /* Replace terminating NULL of list with LIST_SEP */
    pos = temp + strlen(temp);
    if (pos != temp) {
        *pos++ = LIST_SEP[0];
    }

    if (strcpy(pos, val) != pos) {
        return E_FAILURE;
    }

    return nvram_set(key, temp);
}

char *nvram_list_exist(const char *key, const char *val, int magic) {
    char *pos = NULL;

    if (nvram_get_buf(key, temp, BUFFER_SIZE, "") != E_SUCCESS) {
        return (magic == LIST_MAGIC) ? NULL : (char *) E_FAILURE;
    }

    PRINT_MSG("%s ?in %s (%s)\n", val, key, temp);

    if (!val) {
        return (magic == LIST_MAGIC) ? NULL : (char *) E_FAILURE;
    }

    while ((pos = strtok(!pos ? temp : NULL, LIST_SEP))) {
        if (!strcmp(pos, val)) {
            return (magic == LIST_MAGIC) ? pos : (char *) E_SUCCESS;
        }
    }

    return (magic == LIST_MAGIC) ? NULL : (char *) E_FAILURE;
}

int nvram_list_del(const char *key, const char *val) {
    char *pos;

    if (nvram_get_buf(key, temp, BUFFER_SIZE, "nvram_list_del") != E_SUCCESS) {
        return E_SUCCESS;
    }

    PRINT_MSG("%s = %s - %s\n", key, temp, val);

    if (!val) {
        return E_FAILURE;
    }

    /* This will overwrite the temp buffer, but it is OK. */
    if ((pos = nvram_list_exist(key, val, LIST_MAGIC))) {
        while (*pos && *pos != LIST_SEP[0]) {
            *pos++ = LIST_SEP[0];
        }
    }

    return nvram_set(key, temp);
}

char *replace_char(char *key, char oldchar, char newchar)
{
  char *ptr;

  for ( ptr = strchr(key, oldchar); ptr; ptr = strchr(ptr, oldchar) )
    *ptr = newchar;
  return key;
}

char *read_key(const char *key) 
{
    FILE *fp;
    size_t bufsize;
    char value[2049];
    char KEY_PATH[513];
    char TMP[257];

    if ( key )
    {
        memset(TMP, 0, sizeof(TMP));
        memset(KEY_PATH, 0, sizeof(KEY_PATH));
        snprintf(TMP, 0x100u, "%s", key);
        replace_char(TMP, 47, 95);
        snprintf(KEY_PATH, 0x200u, "%s%s", MOUNT_POINT, TMP);
        fflush(stdout);
        if ( access(KEY_PATH, 0) )
        {
            fprintf(stderr, "\x1B[22;31m%s=Unknown\n\x1B[22;00m", key);
            dump_key(key);
            fflush(stderr);
        }
        fp = fopen(KEY_PATH, "r");
        if ( fp )
        {
            memset(value, 0, sizeof(value));
            bufsize = fread(value, 1u, 0x800u, fp);
            fclose(fp);
            if ( bufsize )
                return strdup(value);
            else
                return strdup("");
        }
        else
        {
            return strdup("");
        }
    }
    else
    {
        fwrite("[nvram-faker] NULL argument\n", 1u, 0x1Cu, stderr);
        return strdup("");
    }
}

char *nvram_get_internal(const char *key, const char *func_name) {
/* Some routers pass the key as the second argument, instead of the first. */
/* We attempt to fix this directly in assembly for MIPS if the key is NULL. */
#if defined(mips)
    if (!key) {
        asm ("move %0, $a1" :"=r"(key));
    }
#endif

    if (access(MOUNT_POINT, F_OK))
        return 0;
    else
        return read_key(key);
}

char *nvram_get(const char *key) {
    return nvram_get_internal(key, "nvram_get");
}

char *nvram_safe_get(const char *key) {
    char* ret = nvram_get_internal(key, "nvram_safe_get");
    return ret ? ret : strdup("");
}

char *nvram_default_get(const char *key, const char *val) {
    char *ret = nvram_get_internal(key, "nvram_default_get");

    if (ret) {
        return ret;
    }

    if (val && nvram_set(key, val)) {
        return strdup(val);
    }

    return NULL;
}

int nvram_get_buf(const char *key, char *buf, size_t sz, const char *func_name) {
    char *val;
    if (!buf || !sz) {
        return E_FAILURE;
    }
    val = nvram_get_internal(key, func_name);   
    if (!val) {
        return E_FAILURE;
    }
    *buf = 0;
    memcpy(buf, val, sz);
    return E_SUCCESS;
}

int nvram_get_int(const char *key, const char *func_name) {
    if (!key) {
        return E_FAILURE;
    }

    const char *ret = nvram_get_internal(key, func_name);
    if (!ret) {
        return E_FAILURE;
    }
    int value = atoi(ret);    
    return value;
}

int nvram_getall(char *buf, size_t len) {
    char path[PATH_MAX] = MOUNT_POINT;
    struct dirent *entry;
    size_t pos = 0, ret;
    DIR *dir;
    FILE *f;

    if (!buf || !len) {
        PRINT_MSG("%s\n", "NULL buffer or zero length!");
        return E_FAILURE;
    }

    if (!(dir = opendir(MOUNT_POINT))) {
        PRINT_MSG("Unable to open directory %s!\n", MOUNT_POINT);
        return E_FAILURE;
    }

    while ((entry = readdir(dir))) {
        if (!strncmp(entry->d_name, ".", 1) || !strcmp(entry->d_name, "..")) {
            continue;
        }

        strncpy(path + strlen(MOUNT_POINT), entry->d_name, ARRAY_SIZE(path) - ARRAY_SIZE(MOUNT_POINT) - 1);
        path[PATH_MAX - 1] = '\0';

        /* 检查缓冲区空间是否足够存储键 */
        size_t key_len = strlen(entry->d_name) + 1; /* +1 用于等号 */
        if (pos + key_len > len) {
            /* 缓冲区空间不足，截断数据 */
            PRINT_MSG("Buffer overflow! Truncating data.\n");
            break;
        }
        
        ret = snprintf(buf + pos, len - pos, "%s=", entry->d_name);
        pos += ret;

        if ((f = fopen(path, "rb")) == NULL) {
            /* 如果无法打开，跳过这个条目（可能不是常规文件） */
            pos -= ret; /* 回退缓冲区位置 */
            continue;
        }

        ret = fread(temp, sizeof(*temp), BUFFER_SIZE, f);
        if (ferror(f)) {
            fclose(f);
            closedir(dir);
            PRINT_MSG("Unable to read key: %s!\n", path);
            return E_FAILURE;
        }

        /* 检查缓冲区空间是否足够存储值 */
        if (pos + ret + 1 > len) {
            /* 缓冲区空间不足，截断数据 */
            PRINT_MSG("Buffer overflow! Truncating data.\n");
            fclose(f);
            break;
        }
        
        memcpy(buf + pos, temp, ret);
        buf[pos + ret] = '\0';
        pos += ret + 1;

        fclose(f);
    }

    closedir(dir);
    return E_SUCCESS;
}

int write_key(const char *key, const char *buf)
{
    if ( !key || !*key )
        return E_FAILURE;

    PRINT_MSG("set key: %s\n", key);
    PRINT_MSG("set buffer: %s\n", buf);

    FILE *fp;
    char KEY_PATH[512];
    char KEY_NAME[256];
    memset(KEY_NAME, 0, sizeof(KEY_NAME));
    memset(KEY_PATH, 0, sizeof(KEY_PATH));
    snprintf(KEY_NAME, 255, "%s", key);
    replace_char(KEY_NAME, '/', '_');
    snprintf(KEY_PATH, 512, "%s%s", MOUNT_POINT, KEY_NAME);
    fp = fopen(KEY_PATH, "w");
    if (!fp) {
        return E_FAILURE;
    }
    fputs(buf, fp);
    /* 如果正在记录默认键，将键写入列表文件 */
    if (recording_defaults && defaults_list_fp) {
        fprintf(defaults_list_fp, "%s\n", key);
    }
    fclose(fp);
    return E_SUCCESS;
}

int nvram_set(const char *key, const char *val) {
    if ( access(MOUNT_POINT, 0) )
        return E_FAILURE;
    else
        return write_key(key, val);
}

int nvram_set_int(const char *key, const int val) {
    char charval[512]; /* [sp+18h] [+18h] BYREF */
    snprintf(charval, 512, "%d", val);
    return nvram_set(key, charval);
}

int nvram_set_default(void) {
    /* 在qemu-user环境中，子进程间隔离，使用文件标记避免重复初始化 */
    const char *init_marker = MOUNT_POINT ".defaults_loaded";
    const char *defaults_list = MOUNT_POINT ".defaults_list";
    
    /* 检查初始化标记文件是否存在 */
    if (!access(init_marker, F_OK)) {
        PRINT_MSG("Default values already loaded, skipping...\n");
        return 1;
    }
    
    /* 打开默认值列表文件，用于记录所有设置的键 */
    defaults_list_fp = fopen(defaults_list, "w");
    if (!defaults_list_fp) {
        PRINT_MSG("Warning: Failed to create defaults list file %s!\n", defaults_list);
    }
    
    /* 开启记录默认键 */
    recording_defaults = 1;
    
    int ret = nvram_set_default_builtin();
    PRINT_MSG("Loading built-in default values = %d!\n", ret);

#define NATIVE(a, b) \
    if (!system(a)) { \
        PRINT_MSG("Executing native call to built-in function: %s (%p) = %d!\n", #b, b, b); \
    }

#define TABLE(a) \
    PRINT_MSG("Checking for symbol \"%s\"...\n", #a); \
    if (a) { \
        PRINT_MSG("Loading from native built-in table: %s (%p) = %d!\n", #a, a, nvram_set_default_table(a)); \
    }

#define PATH(a) \
    if (!access(a, R_OK)) { \
        PRINT_MSG("Loading from default configuration file: %s = %d!\n", a, foreach_nvram_from(a, (void (*)(const char *, const char *, void *)) nvram_set, NULL)); \
    }

    NVRAM_DEFAULTS_PATH
#undef PATH
#undef NATIVE
#undef TABLE
    
    /* 关闭记录默认键 */
    recording_defaults = 0;
    
    /* 关闭默认值列表文件 */
    if (defaults_list_fp) {
        fclose(defaults_list_fp);
        defaults_list_fp = NULL;
        PRINT_MSG("Created defaults list file: %s\n", defaults_list);
    }
    
    /* 创建初始化标记文件 */
    FILE *marker_fp = fopen(init_marker, "w");
    if (marker_fp) {
        fclose(marker_fp);
        PRINT_MSG("Created initialization marker: %s\n", init_marker);
    } else {
        PRINT_MSG("Failed to create initialization marker: %s\n", init_marker);
    }

    return 1;
}

static int nvram_set_default_builtin(void) {
    int ret = E_SUCCESS;
    char nvramKeyBuffer[100]="";
    int index=0;

    PRINT_MSG("%s\n", "Setting built-in default values!");

#define ENTRY(a, b, c) \
    if (b(a, c) != E_SUCCESS) { \
        PRINT_MSG("Unable to initialize built-in NVRAM value %s!\n", a); \
        ret = E_FAILURE; \
    }

#define FOR_ENTRY(a, b, c, d, e) \
    index = d; \
    while (index != e) { \
        snprintf(nvramKeyBuffer, 0x1E, a, index++); \
        ENTRY(nvramKeyBuffer, b, c) \
    } \

    NVRAM_DEFAULTS
#undef ENTRY
#undef FOR_ENTRY

    return ret;
}

static int nvram_set_default_table(const char *tbl[]) {
    size_t i = 0;

    while (tbl[i]) {
        nvram_set(tbl[i], tbl[i + 1]);
        i += (tbl[i + 2] != 0 && tbl[i + 2] != (char *) 1) ? 2 : 3;
    }

    return E_SUCCESS;
}

int nvram_unset(const char *key) {
    char path[PATH_MAX] = MOUNT_POINT;

    if (!key) {
        PRINT_MSG("%s\n", "NULL key!");
        return E_FAILURE;
    }

    PRINT_MSG("%s\n", key);

    strncat(path, key, ARRAY_SIZE(path) - ARRAY_SIZE(MOUNT_POINT) - 1);

    if (unlink(path) == -1 && errno != ENOENT) {
        PRINT_MSG("Unable to unlink %s!\n", path);
        return E_FAILURE;
    }
    return E_SUCCESS;
}

int nvram_match(const char *key, const char *val, const char *func_name) {
    if (!key) {
        PRINT_MSG("%s\n", "NULL key!");
        return E_FAILURE;
    }

    if (nvram_get_buf(key, temp, BUFFER_SIZE, func_name) != E_SUCCESS) {
        return !val ? E_SUCCESS : E_FAILURE;
    }

    PRINT_MSG("%s (%s) ?= \"%s\"\n", key, temp, val);

    if (strncmp(temp, val, BUFFER_SIZE)) {
        PRINT_MSG("%s\n", "false");
        return E_FAILURE;
    }

    PRINT_MSG("%s\n", "true");
    return E_SUCCESS;
}

int nvram_invmatch(const char *key, const char *val, const char *func_name) {
    if (!key) {
        PRINT_MSG("%s\n", "NULL key!");
        return E_FAILURE;
    }

    PRINT_MSG("%s ~?= \"%s\"\n", key, val);
    return !nvram_match(key, val, func_name);
}

int nvram_commit(void) {
    sync();

    return E_SUCCESS;
}

/* 仅删除nvram_set_default中设置的值 */
int nvram_clear_defaults(void) {
    const char *defaults_list = MOUNT_POINT ".defaults_list";
    char key[512];
    FILE *fp;
    
    PRINT_MSG("Clearing only default NVRAM values...\n");
    
    /* 检查默认值列表文件是否存在 */
    if (access(defaults_list, R_OK)) {
        PRINT_MSG("Defaults list file %s not found, nothing to clear!\n", defaults_list);
        return E_SUCCESS;
    }
    
    fp = fopen(defaults_list, "r");
    if (!fp) {
        PRINT_MSG("Failed to open defaults list file %s!\n", defaults_list);
        return E_FAILURE;
    }
    
    /* 遍历列表文件，删除每个键 */
    while (fgets(key, sizeof(key), fp)) {
        /* 去除换行符 */
        char *newline = strchr(key, '\n');
        if (newline) {
            *newline = '\0';
        }
        
        /* 删除键 */
        if (strlen(key) > 0) {
            PRINT_MSG("Removing default key: %s\n", key);
            /* 直接执行删除操作，而不是调用 nvram_unset 函数，避免死锁 */
            char path[PATH_MAX] = MOUNT_POINT;
            strncat(path, key, ARRAY_SIZE(path) - ARRAY_SIZE(MOUNT_POINT) - 1);
            if (unlink(path) == -1 && errno != ENOENT) {
                PRINT_MSG("Unable to unlink %s!\n", path);
            }
        }
    }
    
    fclose(fp);
    
    /* 删除列表文件和初始化标记 */
    unlink(defaults_list);
    unlink(MOUNT_POINT ".defaults_loaded");
    
    PRINT_MSG("Default values cleared successfully!\n");
    return E_SUCCESS;
}

/* DIR-615I2, DIR-615I3, DIR-825C1 patch */
int VCTGetPortAutoNegSetting(char *a1, int a2){
    PRINT_MSG("%s\n", "Dealing wth ioctl ...");
    return 0;
}

/* netgear 'Rxxxx' series patch to prevent infinite loop in httpd */
int agApi_fwGetFirstTriggerConf(char *a1)
{
    PRINT_MSG("%s\n", "agApi_fwGetFirstTriggerConf called!");
    return 1;
}

/* netgear 'Rxxxx' series patch to prevent infinite loop in httpd */
int agApi_fwGetNextTriggerConf(char *a1)
{
    PRINT_MSG("%s\n", "agApi_fwGetNextTriggerConf called!");
    return 1;
}

/* Hack to use static variables in shared library */
#include "alias.c"
