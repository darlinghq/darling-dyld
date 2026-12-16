/*
 * The dyld introspection SPI that CoreSymbolication, ktrace and similar tools import from libdyld.
 *
 * The prototypes are written from memory of Apple's dyld_introspection.h (dyld-1042 and later) and have not been compared with
 * the original: the macOS SDK does not ship it. Darling implements only what its own libdyld can answer, over the images of
 * the current process (see src/dyldAPIsInLibSystem.cpp).
 */
#ifndef _MACH_O_DYLD_INTROSPECTION_H_
#define _MACH_O_DYLD_INTROSPECTION_H_

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <mach/kern_return.h>
#include <mach/port.h>
#include <uuid/uuid.h>

#if __cplusplus
extern "C" {
#endif

typedef struct dyld_process_s*          dyld_process_t;
typedef struct dyld_process_snapshot_s* dyld_process_snapshot_t;
typedef struct dyld_shared_cache_s*     dyld_shared_cache_t;
typedef struct dyld_image_s*            dyld_image_t;

// processes and their images
extern dyld_process_t           dyld_process_create_for_current_task(void);
extern dyld_process_t           dyld_process_create_for_task(mach_port_t task, kern_return_t* kr);
extern void                     dyld_process_dispose(dyld_process_t process);
extern dyld_process_snapshot_t  dyld_process_snapshot_create_for_process(dyld_process_t process, kern_return_t* kr);
extern void                     dyld_process_snapshot_dispose(dyld_process_snapshot_t snapshot);
extern void                     dyld_process_snapshot_for_each_image(dyld_process_snapshot_t snapshot, void (^block)(dyld_image_t image));
extern dyld_shared_cache_t      dyld_process_snapshot_get_shared_cache(dyld_process_snapshot_t snapshot);

// one image
extern bool                     dyld_image_copy_uuid(dyld_image_t image, uuid_t* uuid);
extern const char*              dyld_image_get_installname(dyld_image_t image);
extern const char*              dyld_image_get_file_path(dyld_image_t image);
extern bool                     dyld_image_for_each_segment_info(dyld_image_t image,
                                    void (^block)(const char* segmentName, uint64_t vmAddr, uint64_t vmSize, int perm));
extern bool                     dyld_image_content_for_segment(dyld_image_t image, const char* segmentName,
                                    void (^contentReader)(const void* content, uint64_t vmAddr, uint64_t vmSize));

// shared caches
extern void                     dyld_for_each_installed_shared_cache(void (^block)(dyld_shared_cache_t cache));
extern void                     dyld_shared_cache_for_each_file(dyld_shared_cache_t cache, void (^block)(const char* filePath));
extern void                     dyld_shared_cache_for_each_image(dyld_shared_cache_t cache, void (^block)(dyld_image_t image));
extern uint64_t                 dyld_shared_cache_get_base_address(dyld_shared_cache_t cache);
extern uint64_t                 dyld_shared_cache_get_mapped_size(dyld_shared_cache_t cache);
extern bool                     dyld_shared_cache_is_mapped_private(dyld_shared_cache_t cache);
extern void                     dyld_shared_cache_copy_uuid(dyld_shared_cache_t cache, uuid_t* uuid);

#if __cplusplus
}
#endif

#endif /* _MACH_O_DYLD_INTROSPECTION_H_ */
