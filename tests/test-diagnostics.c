#include "diagnostics.h"
#include <glib/gstdio.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
static void bounded(void) {
    g_autofree char *dir=g_dir_make_tmp("nmctl-log-test-XXXXXX",NULL);
    g_autofree char *path=g_build_filename(dir,"daemon.log",NULL);
    g_autofree char *old=g_strconcat(path,".1",NULL);
    g_autofree char *large=g_strnfill(20000,'x'); g_assert_true(g_file_set_contents(path,large,-1,NULL));
    pid_t child=fork(); g_assert_cmpint(child,>=,0);
    if (!child) {
        if (!diagnostics_init(path,4096,NULL)) _exit(2);
        if (!diagnostics_redirect_stdio(NULL)) _exit(3);
        for (int i=0;i<300;i++) g_message("bounded-log-fixture-%d",i);
        if (write(STDOUT_FILENO,"stdout-after-rotation\n",22)!=22) _exit(4);
        if (write(STDERR_FILENO,"stderr-after-rotation\n",22)!=22) _exit(5);
        _exit(0);
    }
    int status; waitpid(child,&status,0); g_assert_true(WIFEXITED(status)); g_assert_cmpint(WEXITSTATUS(status),==,0);
    struct stat st; g_assert_cmpint(stat(path,&st),==,0); g_assert_cmpuint(st.st_size,<=,4096);
    g_assert_cmpint(stat(old,&st),==,0); g_assert_cmpuint(st.st_size,<=,4096);
    g_autofree char *text=NULL; g_assert_true(g_file_get_contents(path,&text,NULL,NULL));
    g_assert_nonnull(strstr(text,"bounded-log-fixture-299"));
    g_assert_nonnull(strstr(text,"stdout-after-rotation"));
    g_assert_nonnull(strstr(text,"stderr-after-rotation"));
    g_remove(path); g_remove(old); g_rmdir(dir);
}
int main(int argc,char **argv) { g_test_init(&argc,&argv,NULL); g_test_add_func("/diagnostics/bounded-log",bounded); return g_test_run(); }
