#ifndef INCLUDE_NVRAM_H
#define INCLUDE_NVRAM_H



/* Sets default NVRAM values using the built-in NVRAM_DEFAULTS table. */
static int nvram_set_default_builtin(void);
/* Sets default NVRAM values using the override values from OVERRIDE_POINT. Will hold lock. */
static int nvram_set_default_image(void);
/* Sets default NVRAM values from external table defined in NVRAM_DEFAULTS_PATH. */
static int nvram_set_default_table(const char *tbl[]);

/* The following functions form the standard NVRAM API. Functions that return integers
 * will generally return E_SUCCESS/E_FAILURE, with the exception of nvram_get_int(). */

/* Initializes NVRAM with default values. Will hold lock. */
int nvram_init(void);
/* Restores original NVRAM default values. */
int nvram_reset(void);
/* Clears NVRAM values. Will hold lock. */
int nvram_clear(void);
/* Pretends to close NVRAM, does nothing. */
int nvram_close(void);
/* Pretends to commit NVRAM, actually synchronizes file system. */
int nvram_commit(void);

/* Given a key, gets the corresponding NVRAM value. If key is non-existent, returns NULL.
 * Will dynamically allocate memory, so the user should call free(). */
char *nvram_get(const char *key);
/* Internal version of nvram_get with additional parameter for function name */
char *nvram_get_internal(const char *key, const char *func_name);
/* Given a key, gets the corresponding NVRAM value. If key is non-existent, returns "".
 * Will dynamically allocate memory. */
char *nvram_safe_get(const char *key);
/* Given a key, gets the corresponding NVRAM value. If key is non-existent, returns val.
 * Otherwise, returns NULL. Will dynamically allocate memory. */
char *nvram_default_get(const char *key, const char *val);
/* Given a key, gets the corresponding NVRAM value into a user-supplied buffer.
 * Will hold lock. */
int nvram_get_buf(const char *key, char *buf, size_t sz, const char *func_name);
/* Given a key, gets the corresponding NVRAM value as integer. If key is non-existent, returns E_FAILURE.
 * Will hold lock. */
int nvram_get_int(const char *key, const char *func_name);
/* Gets all NVRAM keys and values into a user-supplied buffer, of the format "key=value...".
 * Will hold lock. */
int nvram_getall(char *buf, size_t len);

/* Given a key and value, sets the corresponding NVRAM value. Will hold lock. */
int nvram_set(const char *key, const char *val);
/* Given a key and value as integer, sets the corresponding NVRAM value. Will hold lock. */
int nvram_set_int(const char *key, const int val);
/* Given a key and value, directly writes to the underlying storage. Will hold lock. */
int write_key(const char *key, const char *buf);
/* Given a key, unsets the corresponding NVRAM value. Will hold lock. */
int nvram_unset(const char *key);
/* Reloads default NVRAM values. */
int nvram_set_default(void);

/* Adds a list entry to a NVRAM value. */
int nvram_list_add(const char *key, const char *val);
/* Checks whether a list entry exists in a NVRAM value. If the magic argument
 * is equal to LIST_MAGIC, will either return a pointer to the match or NULL. */
char *nvram_list_exist(const char *key, const char *val, int magic);
/* Deletes a list entry from a NVRAM value. */
int nvram_list_del(const char *key, const char *val);

/* Given a key, checks whether the corresponding NVRAM value matches val. */
int nvram_match(const char *key, const char *val, const char *func_name);
/* Given a key, checks whether the corresponding NVRAM value does not match val. */
int nvram_invmatch(const char *key, const char *val, const char *func_name);

/* APMIB functions */
int apmib_init(void);
int apmib_reinit(void);
int apmib_read_boot_version(int);
int apmib_updateFlash(int, int, int, int, int, int);
int apmib_update(const int key);
int apmib_get(const int key, void *buf);
int apmib_getDef(const int key, void *buf);
int apmib_set(const int key, void *buf);

#endif
