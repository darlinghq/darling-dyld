#include_next <libproc_internal.h>
/* xnu libsyscall/wrappers/libproc; not in the wrappers Darling builds */
__BEGIN_DECLS
int proc_set_dyld_all_image_info(void* buffer, size_t size);
__END_DECLS
