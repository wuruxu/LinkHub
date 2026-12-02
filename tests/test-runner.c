#include "policy.h"
#include <glib/gstdio.h>
#include <signal.h>
#include <unistd.h>
#include <stdio.h>

static void fast_exit(void) {
    const char *quick[]={"/bin/true",NULL};
    for (guint i=0;i<128;i++) {
        g_autoptr(GError) error=NULL;
        g_assert_true(policy_run_timeout(quick,NULL,NULL,&error,2));
        g_assert_no_error(error);
    }
    const char *failure[]={"/bin/false",NULL};
    g_autoptr(GError) error=NULL;
    g_assert_false(policy_run_timeout(failure,NULL,NULL,&error,2));
    g_assert_nonnull(strstr(error->message,"exit=1 signal=0 timeout=0"));
}

static void descendants(gconstpointer data) {
    gboolean parent_exits=GPOINTER_TO_INT(data);
    g_autofree char *dir=g_dir_make_tmp("nmctl-runner-XXXXXX",NULL);
    g_autofree char *marker=g_build_filename(dir,"late-write",NULL);
    const char *script=parent_exits ?
        "import subprocess,sys; subprocess.Popen([sys.executable,'-c',\"import time,sys; time.sleep(2); open(sys.argv[1],'w').write('late')\",sys.argv[1]],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)":
        "import subprocess,sys,time; subprocess.Popen([sys.executable,'-c',\"import time,sys; time.sleep(2); open(sys.argv[1],'w').write('late')\",sys.argv[1]]); time.sleep(10)";
    const char *argv[]={"/usr/bin/python3","-c",script,marker,NULL};
    g_autoptr(GError) error=NULL;
    gint64 start=g_get_monotonic_time();
    gboolean ok=policy_run_timeout(argv,NULL,NULL,&error,parent_exits ? 5:1);
    if (parent_exits) g_assert_no_error(error);
    g_assert_cmpint(ok,==,parent_exits);
    if (!parent_exits) g_assert_nonnull(strstr(error->message,"timeout=1"));
    g_assert_cmpint(g_get_monotonic_time()-start,<,3*G_USEC_PER_SEC);
    g_usleep(2200000);
    g_assert_false(g_file_test(marker,G_FILE_TEST_EXISTS));
    g_rmdir(dir);
}
static void inherited_pipe(void) {
    const char *argv[]={"/usr/bin/python3","-c",
        "import subprocess; subprocess.Popen(['/usr/bin/sleep','10'])",NULL};
    g_autoptr(GError) error=NULL;
    gint64 start=g_get_monotonic_time();
    g_assert_false(policy_run_timeout(argv,NULL,NULL,&error,1));
    g_assert_nonnull(strstr(error->message,"timeout=1"));
    g_assert_cmpint(g_get_monotonic_time()-start,<,3*G_USEC_PER_SEC);
}
static void separate_keeper(void) {
    const char *argv[]={"/usr/bin/python3","-c",
        "import subprocess; p=subprocess.Popen(['/usr/bin/sleep','10'],start_new_session=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); print(p.pid)",NULL};
    g_autofree char *output=NULL;
    g_assert_true(policy_run_timeout(argv,NULL,&output,NULL,2));
    pid_t pid=(pid_t)g_ascii_strtoll(output,NULL,10);
    g_assert_cmpint(pid,>,1);
    g_assert_cmpint(kill(pid,0),==,0);
    g_assert_cmpint(kill(pid,SIGTERM),==,0);
}
int main(int argc,char **argv) {
    /* Used inside the isolated network integration test to exercise the exact
     * daemon process-group wrapper around the actual Python backend. */
    if (argc>2 && !strcmp(argv[1],"--run")) {
        GString *input=g_string_new(NULL); char buffer[4096]; size_t n;
        while ((n=fread(buffer,1,sizeof buffer,stdin))) g_string_append_len(input,buffer,n);
        g_autofree char *output=NULL; g_autoptr(GError) error=NULL;
        gboolean ok=policy_run_timeout((const char *const *)(argv+2),input->str,&output,&error,35);
        g_string_free(input,TRUE);
        if (output) g_print("%s",output);
        if (!ok) g_printerr("%s\n",error->message);
        return ok ? 0:1;
    }
    g_test_init(&argc,&argv,NULL);
    g_test_add_func("/runner/fast-exit",fast_exit);
    g_test_add_data_func("/runner/timeout-descendants",GINT_TO_POINTER(FALSE),descendants);
    g_test_add_data_func("/runner/normal-exit-descendants",GINT_TO_POINTER(TRUE),descendants);
    g_test_add_func("/runner/inherited-pipe",inherited_pipe);
    g_test_add_func("/runner/separate-keeper",separate_keeper);
    return g_test_run();
}
