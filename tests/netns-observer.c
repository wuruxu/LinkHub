/* Kernel integration probe driven by test-netns.py, inside its network namespace. */
#include "observe.h"
#include <stdio.h>
#include <string.h>

int main(int argc,char **argv) {
    if (argc!=2) return 2;
    Observer *o=observer_new(policy_run,NULL,argv[1]);
    g_autoptr(GPtrArray) clients=g_ptr_array_new_with_free_func((GDestroyNotify)client_free);
    for (guint i=1;i<=2;i++) {
        Client *c=g_new0(Client,1); c->iface=g_strdup("lan0"); c->mac=g_strdup_printf("02:00:00:00:00:%02x",i);
        g_ptr_array_add(clients,c);
        for (guint j=1;j<=2;j++) {
            g_autofree char *alias=g_strdup_printf("nmc%04x%c/02:4e:4d:00:%02x:%02x",i,j==1 ? 'd':'v',i,j);
            g_autofree char *key=g_strdup_printf("lan0/%s",c->mac); observer_alias(o,alias,key);
        }
    }
    GError *error=NULL;
    if (!observer_update(o,clients,"wan0","wg-test","8.155.139.254",1,"fixture",&error)) {
        g_printerr("%s\n",error->message); return 1;
    }
    puts("ready"); fflush(stdout);
    char line[64];
    while (fgets(line,sizeof line,stdin)) {
        if (g_str_has_prefix(line,"forget")) observer_forget_device(o,"lan0/02:00:00:00:00:01",g_get_monotonic_time());
        if (g_str_has_prefix(line,"snapshot")) {
            g_autoptr(GVariant) all=observer_snapshot(o,clients,g_get_monotonic_time());
            for (guint i=0;i<2;i++) {
                g_autoptr(GVariant) entry=g_variant_get_child_value(all,i); const char *mode=""; gint64 at=0;
                g_variant_lookup(entry,"ObservedMode","&s",&mode); g_variant_lookup(entry,"ObservedAt","x",&at);
                printf("%s %" G_GINT64_FORMAT "%c",mode,at,i ? '\n':' ');
            }
            fflush(stdout);
        }
    }
    gboolean ok=observer_cleanup(o,&error); observer_free(o); return ok ? 0:1;
}
