#include "diagnostics.h"
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>

static GMutex log_lock;
static int log_fd=-1;
static char *previous_path;
static gsize log_limit;
static gboolean write_all(int fd,const char *text,gsize length) {
    while (length) {
        ssize_t n=write(fd,text,length);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) return FALSE;
        text+=n; length-=n;
    }
    return TRUE;
}
static gboolean rotate_log(off_t size) {
    /* Keep a bounded tail, including when upgrading from an unbounded log.
     * Truncate the same inode so redirected stdout/stderr remain attached. */
    gsize length=MIN((guint64)size,log_limit);
    g_autofree char *tail=g_malloc(length);
    ssize_t n=pread(log_fd,tail,length,size-length);
    if (n<0) return FALSE;
    int previous=open(previous_path,O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC|O_NOFOLLOW,0600);
    if (previous<0) return FALSE;
    gboolean ok=write_all(previous,tail,n); close(previous);
    return ok && ftruncate(log_fd,0)==0;
}
static GLogWriterOutput log_writer(GLogLevelFlags level,const GLogField *fields,gsize count,gpointer data) {
    (void)data;
    const char *domain=NULL;
    for (gsize i=0;i<count;i++) if (!strcmp(fields[i].key,"GLIB_DOMAIN")) domain=fields[i].value;
    if (g_log_writer_default_would_drop(level,domain)) return G_LOG_WRITER_HANDLED;
    g_autofree char *line=g_log_writer_format_fields(level,fields,count,FALSE);
    gsize length=MIN(strlen(line),log_limit-1);
    while (length && !g_utf8_validate(line,length,NULL)) length--;
    g_mutex_lock(&log_lock);
    struct stat st;
    gboolean ok=fstat(log_fd,&st)==0;
    if (ok && (guint64)st.st_size+length+1>log_limit) ok=rotate_log(st.st_size);
    if (ok) ok=write_all(log_fd,line,length) && write_all(log_fd,"\n",1);
    g_mutex_unlock(&log_lock);
    return ok ? G_LOG_WRITER_HANDLED:g_log_writer_default(level,fields,count,NULL);
}
static void legacy_log(const char *domain,GLogLevelFlags level,const char *message,gpointer data) {
    GLogField fields[]={{"GLIB_DOMAIN",domain ?: "",-1},{"MESSAGE",message,-1}};
    log_writer(level,fields,G_N_ELEMENTS(fields),data);
}
gboolean diagnostics_init(const char *path,gsize limit,GError **error) {
    g_return_val_if_fail(log_fd<0 && limit>=1024,FALSE);
    log_fd=open(path,O_RDWR|O_APPEND|O_CREAT|O_CLOEXEC|O_NOFOLLOW,0600);
    if (log_fd<0) {
        g_set_error(error,G_FILE_ERROR,g_file_error_from_errno(errno),"打开诊断日志失败：%s",g_strerror(errno)); return FALSE;
    }
    log_limit=limit; previous_path=g_strconcat(path,".1",NULL);
    g_log_set_writer_func(log_writer,NULL,NULL);
    g_log_set_default_handler(legacy_log,NULL); return TRUE;
}
gboolean diagnostics_redirect_stdio(GError **error) {
    g_return_val_if_fail(log_fd>=0,FALSE);
    if (dup2(log_fd,STDOUT_FILENO)<0 || dup2(log_fd,STDERR_FILENO)<0) {
        g_set_error(error,G_FILE_ERROR,g_file_error_from_errno(errno),"重定向诊断输出失败：%s",g_strerror(errno));
        return FALSE;
    }
    return TRUE;
}
