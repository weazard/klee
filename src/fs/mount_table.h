/*
 * Klee - Userspace bwrap translation layer
 * Virtual mount table management
 */
#ifndef KLEE_MOUNT_TABLE_H
#define KLEE_MOUNT_TABLE_H

#include "fs/radix_tree.h"
#include "fs/overlay.h"
#include "config.h"
#include "util/arena.h"
#include <stdbool.h>
#include <sys/types.h>
#include <linux/limits.h>
#include <stdint.h>

typedef struct klee_mount {
    MountType type;
    char *source;       /* host path (for binds) */
    char *dest;         /* guest path */
    char *link_path;    /* backing directory entry for a virtual symlink */
    unsigned long flags;
    bool is_readonly;
    int perms;
    struct klee_mount *stacked;  /* shadow stack for overlapping mounts */
    KleeOverlayMount *overlay;  /* overlay state (for overlay mounts) */
    char *overlay_prefix;       /* relative root of a bind into an overlay */
    uint64_t id;                /* stable across inherited views */
} KleeMount;

typedef struct klee_mount_table {
    KleeRadixTree *tree;
    size_t num_mounts;
    char *virtual_root;    /* pivot_root prefix, default "/" */
    char *link_dir;
    KleeArena *arena;
} KleeMountTable;

/* Create a new mount table */
KleeMountTable *klee_mount_table_create(void);
KleeMountTable *klee_mount_table_clone(const KleeMountTable *mt);

/* Destroy mount table */
void klee_mount_table_destroy(KleeMountTable *mt);

/* Populate mount table from config mount ops */
int klee_mount_table_populate(KleeMountTable *mt, const KleeConfig *cfg);

/* Add a single mount entry */
int klee_mount_table_add(KleeMountTable *mt, MountType type,
                          const char *source, const char *dest,
                          bool readonly, int perms);

/* Resolve a guest path to the best matching mount.
 * Returns the mount entry, or NULL if no mount matches. */
KleeMount *klee_mount_table_resolve(const KleeMountTable *mt,
                                     const char *guest_path);
int klee_mount_table_overlay_relative(const KleeMountTable *mt, const char *guest_path,
                                       char *relative, size_t size);

/* Translate a guest path to a host path.
 * Performs prefix substitution based on the best matching mount.
 * Returns 0 on success, negative errno on failure.
 * host_path_out must be at least PATH_MAX bytes. */
int klee_mount_table_translate(const KleeMountTable *mt,
                                const char *guest_path,
                                char *host_path_out, size_t out_size);

/* Translate the path a syscall works on.  access says what the call does
 * with it, which an overlay mount prepares for (copy-up, whiteouts).
 * klee_mount_table_translate is KLEE_OV_LOOKUP, for path walks. */
int klee_mount_table_translate_access(const KleeMountTable *mt,
                                       const char *guest_path,
                                       char *host_path_out, size_t out_size,
                                       KleeOvAccess access);
int klee_mount_table_translate_nofollow(const KleeMountTable *mt,
                                         const char *guest_path,
                                         char *host_path_out, size_t out_size,
                                         KleeOvAccess access);
/* Require a visible name for path walks. An already-open file descriptor
 * retains its original layer even when another layer hides its name. */
int klee_mount_table_host_to_guest(const KleeMountTable *mt, const char *host_path,
                                    char *guest, size_t size, bool require_visible);

/* The overlay a guest path is in, or NULL */
KleeOverlayMount *klee_mount_table_overlay_at(const KleeMountTable *mt,
                                               const char *guest_path);

/* Check if a guest path is on a read-only mount */
bool klee_mount_table_is_readonly(const KleeMountTable *mt,
                                   const char *guest_path);

/* Make a resolved guest path and its submounts read-only in this view. */
int klee_mount_table_readonly_subtree(KleeMountTable *mt, const char *guest);

/* Set the virtual root prefix (for pivot_root simulation) */
void klee_mount_table_set_root(KleeMountTable *mt, const char *root);

/* Get virtual root */
const char *klee_mount_table_get_root(const KleeMountTable *mt);

/* Generate /proc/self/mountinfo content */
int klee_mount_table_gen_mountinfo(const KleeMountTable *mt,
                                    char *buf, size_t buf_size);

/* Apply pressure-vessel overrides as explicit mount entries.
 * Scans the overrides directory and adds individual MOUNT_SYMLINK/BIND
 * entries so they take precedence over the general /usr bind mount,
 * emulating what overlayfs would do in a real bwrap container. */
void klee_mount_table_apply_pv_overrides(KleeMountTable *mt);

/* Apply Flatpak GL extension library symlinks.
 * Scans GL extension lib/ directories and adds MOUNT_SYMLINK entries
 * at the parent library directory so the dynamic linker can find
 * GL libraries (libGLX_mesa.so.0, libEGL_mesa.so.0, etc.) at the
 * standard search paths. */
void klee_mount_table_apply_gl_extensions(KleeMountTable *mt);

/* Debug dump */
void klee_mount_table_dump(const KleeMountTable *mt);

#endif /* KLEE_MOUNT_TABLE_H */
