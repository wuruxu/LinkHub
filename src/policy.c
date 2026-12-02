#define G_LOG_DOMAIN "nmctl-policy"
#include "policy.h"
#include "config.h"
#include <glib-unix.h>
#include <glib/gstdio.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <json-glib/json-glib.h>
#include <signal.h>
#include <unistd.h>

typedef struct {
    GMainLoop *loop; GSubprocess *process;
    char *out,*err; GError *error; gboolean ok,timed_out; pid_t pgid;
} Run;
static void communicated(GObject *source,GAsyncResult *result,gpointer data) {
    Run *r=data;
    r->ok=g_subprocess_communicate_utf8_finish(G_SUBPROCESS(source),result,&r->out,&r->err,&r->error);
    g_main_loop_quit(r->loop);
}
static gboolean timed_out(gpointer data) {
    Run *r=data; r->timed_out=TRUE;
    if (r->pgid>0) kill(-r->pgid,SIGKILL);
    g_subprocess_force_exit(r->process); return G_SOURCE_REMOVE;
}
static void command_session(gpointer data) {
    int fd=GPOINTER_TO_INT(data);
    pid_t pgid=setsid();
    if (pgid<0) _exit(126);
    /* Publish the group before exec, while even a short-lived leader exists.
     * One pid_t fits in an atomic pipe write. Only async-signal-safe calls here. */
    ssize_t n;
    do { n=write(fd,&pgid,sizeof pgid); } while (n<0 && errno==EINTR);
    if (n!=sizeof pgid) _exit(126);
    close(fd);
}
static GSubprocess *spawn_command(const char *const *argv,pid_t *pgid,GError **error) {
    int fds[2];
    if (!g_unix_open_pipe(fds,O_CLOEXEC,error)) return NULL;
    g_autoptr(GSubprocessLauncher) launcher=g_subprocess_launcher_new(G_SUBPROCESS_FLAGS_STDIN_PIPE|G_SUBPROCESS_FLAGS_STDOUT_PIPE|G_SUBPROCESS_FLAGS_STDERR_PIPE);
    g_subprocess_launcher_setenv(launcher,"LC_ALL","C",TRUE);
    const int child_fd=3; /* Private to child setup; closed before executing argv. */
    g_subprocess_launcher_take_fd(launcher,fds[1],child_fd);
    g_subprocess_launcher_set_child_setup(launcher,command_session,GINT_TO_POINTER(child_fd),NULL);
    g_autoptr(GSubprocess) proc=g_subprocess_launcher_spawnv(launcher,argv,error);
    g_subprocess_launcher_close(launcher); /* Drop the parent writer, including on setup failure. */
    ssize_t n=0;
    if (proc) {
        do { n=read(fds[0],pgid,sizeof *pgid); } while (n<0 && errno==EINTR);
    }
    close(fds[0]);
    if (!proc) return NULL;
    if (n!=sizeof *pgid || *pgid<=1) {
        g_subprocess_force_exit(proc);
        g_subprocess_wait(proc,NULL,NULL);
        g_set_error(error,G_IO_ERROR,G_IO_ERROR_FAILED,"%s: 未能获取子进程组 ID",argv[0]);
        return NULL;
    }
    return g_steal_pointer(&proc);
}
gboolean policy_run(const char *const *argv,const char *input,char **output,GError **error,gpointer data) {
    (void)data; return policy_run_timeout(argv,input,output,error,8);
}
gboolean policy_run_timeout(const char *const *argv,const char *input,char **output,GError **error,guint seconds) {
    Run r={0};
    g_autoptr(GSubprocess) proc=spawn_command(argv,&r.pgid,error);
    if (!proc) return FALSE;
    GMainContext *context=g_main_context_new(); g_main_context_push_thread_default(context);
    r.loop=g_main_loop_new(context,FALSE); r.process=proc;
    GSource *timer=g_timeout_source_new_seconds(seconds); g_source_set_callback(timer,timed_out,&r,NULL); g_source_attach(timer,context);
    g_subprocess_communicate_utf8_async(proc,input,NULL,communicated,&r);
    g_main_loop_run(r.loop); g_source_destroy(timer); g_source_unref(timer);
    /* A helper may exit leaving a temporary descendant behind. Registered
     * namespace keepers deliberately live in separate sessions. */
    if (r.pgid>0) kill(-r.pgid,SIGKILL);
    g_main_loop_unref(r.loop); g_main_context_pop_thread_default(context); g_main_context_unref(context);
    gboolean ok=r.ok && !r.timed_out && g_subprocess_get_successful(proc);
    if (!ok) {
        int status=r.ok && g_subprocess_get_if_exited(proc) ? g_subprocess_get_exit_status(proc):-1;
        int signal=r.ok && g_subprocess_get_if_signaled(proc) ? g_subprocess_get_term_sig(proc):0;
        g_set_error(error,G_IO_ERROR,G_IO_ERROR_FAILED,"%s: exit=%d signal=%d timeout=%d: %s",argv[0],status,signal,r.timed_out,
            r.timed_out ? "执行超时" : (r.err && *r.err ? r.err : (r.error ? r.error->message : "执行失败")));
    }
    if (output) *output=g_steal_pointer(&r.out);
    g_free(r.out); g_free(r.err); g_clear_error(&r.error); return ok;
}
static void log_text(guint64 id,const char *label,const char *text) {
    if (!text || !*text) return;
    g_autofree char *short_text=g_strndup(text,4096);
    g_autofree char *escaped=g_strescape(short_text,NULL);
    g_message("request=%" G_GUINT64_FORMAT " %s=%s%s",id,label,escaped,strlen(text)>4096 ? " [truncated]":"");
}
static gboolean run(Policy *p,const char *const *argv,const char *input,char **out,GError **error) {
    if (!p->request_id) return p->runner(argv,input,out,error,p->runner_data);
    g_autofree char *command=g_strjoinv(" ",(char**)argv),*captured=NULL;
    g_autoptr(GError) e=NULL;
    gint64 started=g_get_monotonic_time();
    log_text(p->request_id,"command",command);
    log_text(p->request_id,"stdin",input);
    gboolean ok=p->runner(argv,input,out ?: &captured,&e,p->runner_data);
    g_message("request=%" G_GUINT64_FORMAT " command_result=%s elapsed_ms=%" G_GINT64_FORMAT,p->request_id,ok ? "ok":"failed",(g_get_monotonic_time()-started)/1000);
    log_text(p->request_id,"stdout",out ? *out:captured);
    if (e) log_text(p->request_id,"error",e->message);
    if (!ok && e) g_propagate_error(error,g_steal_pointer(&e));
    return ok;
}

static const char *vpn_iface(const Policy *p) { return p->vpn_iface ?: "wg0-mullvad"; }
static const char *vpn_dns(const Policy *p) { return p->vpn_dns ?: "10.64.0.1"; }
static const char *direct_server(const Policy *p) { return p->direct_server ?: "8.155.139.254"; }
static gboolean ipv4(const char *s) {
    g_autoptr(GInetAddress) a=s ? g_inet_address_new_from_string(s) : NULL;
    return a && g_inet_address_get_family(a)==G_SOCKET_FAMILY_IPV4 && valid_host_address(s);
}
static gboolean ip(Policy *p,int family,const char *operation,const char *input,char **out,GError **error) {
    const char *argv[]={IP_PATH,"-N",family==4 ? "-4":"-6",NULL,NULL,NULL,NULL,NULL};
    if (!strcmp(operation,"batch")) { argv[3]="-batch"; argv[4]="-"; }
    else if (!strcmp(operation,"routes")) { argv[3]="route"; argv[4]="show"; argv[5]="table"; argv[6]="all"; }
    else { argv[3]="rule"; argv[4]="show"; }
    return run(p,argv,input,out,error);
}
static gboolean namespace_table(guint64 table) {
    g_autoptr(JsonParser) parser=json_parser_new();
    if (!json_parser_load_from_file(parser,"/run/nmctl/namespaces.json",NULL) || !JSON_NODE_HOLDS_OBJECT(json_parser_get_root(parser))) return FALSE;
    JsonObject *root=json_node_get_object(json_parser_get_root(parser));
    JsonObject *ds=json_object_get_object_member(root,"devices"); if (!ds) return FALSE;
    GList *keys=json_object_get_members(ds); gboolean owned=FALSE;
    for (GList *it=keys;it;it=it->next) {
        JsonObject *d=json_object_get_object_member(ds,it->data);
        if ((guint64)json_object_get_int_member(d,"route_direct")==table || (guint64)json_object_get_int_member(d,"route_vpn")==table) { owned=TRUE; break; }
    }
    g_list_free(keys); return owned;
}
/* Read kernel state rather than assuming that a configured VPN is available. */
gboolean policy_probe_interfaces(Policy *p,GVariant **choices,GError **error) {
    if (!valid_iface(vpn_iface(p))) {
        g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_ARGUMENT,"VPN 接口名称不合法"); return FALSE;
    }
    p->vpn_up=FALSE;
    const char *args[]={IP_PATH,"-j","link","show",NULL};
    const char *routes[]={IP_PATH,"-j","-4","route","show","table","all",NULL};
    g_autofree char *links=NULL,*text=NULL;
    if (!run(p,args,NULL,&links,error) || !run(p,routes,NULL,&text,error)) return FALSE;
    g_autoptr(JsonParser) parser=json_parser_new();
    if (!json_parser_load_from_data(parser,links ?: "",-1,error)) return FALSE;
    g_autoptr(GHashTable) up=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    g_autoptr(GHashTable) routed=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    JsonNode *root=json_parser_get_root(parser);
    if (!JSON_NODE_HOLDS_ARRAY(root)) goto invalid;
    JsonArray *array=json_node_get_array(root);
    for (guint i=0;i<json_array_get_length(array);i++) {
        JsonNode *node=json_array_get_element(array,i); if (!JSON_NODE_HOLDS_OBJECT(node)) goto invalid;
        JsonObject *obj=json_node_get_object(node);
        const char *name=json_object_get_string_member_with_default(obj,"ifname","");
        if (!valid_iface(name)) continue;
        if (!json_object_has_member(obj,"flags")) continue;
        JsonNode *flags_node=json_object_get_member(obj,"flags");
        if (!JSON_NODE_HOLDS_ARRAY(flags_node)) goto invalid;
        JsonArray *flags=json_node_get_array(flags_node);
        for (guint j=0;j<json_array_get_length(flags);j++)
            if (!g_strcmp0(json_array_get_string_element(flags,j),"UP")) g_hash_table_add(up,g_strdup(name));
    }
    if (!json_parser_load_from_data(parser,text ?: "",-1,error)) return FALSE;
    root=json_parser_get_root(parser); if (!JSON_NODE_HOLDS_ARRAY(root)) goto invalid;
    array=json_node_get_array(root);
    for (guint i=0;i<json_array_get_length(array);i++) {
        JsonNode *node=json_array_get_element(array,i); if (!JSON_NODE_HOLDS_OBJECT(node)) goto invalid;
        JsonObject *obj=json_node_get_object(node);
        const char *dev=json_object_get_string_member_with_default(obj,"dev","");
        if (!g_hash_table_contains(up,dev) || strcmp(json_object_get_string_member_with_default(obj,"dst",""),"default"))
            continue;
        /* Ignore our own cached default: it must not make an unavailable VPN look live. */
        JsonNode *table=json_object_get_member(obj,"table");
        if (table && JSON_NODE_HOLDS_VALUE(table)) {
            if (json_node_get_value_type(table)==G_TYPE_STRING) {
                const char *name=json_node_get_string(table);
                guint64 number=g_ascii_strtoull(name,NULL,10);
                if (!g_strcmp0(name,POLICY_VPN_TABLE) || !g_strcmp0(name,POLICY_TABLE) || namespace_table(number)) continue;
            } else {
                gint64 number=json_node_get_int(table);
                if (number==42421 || number==42420 || namespace_table(number)) continue;
            }
        }
        g_hash_table_add(routed,g_strdup(dev));
    }
    p->vpn_up=g_hash_table_contains(routed,vpn_iface(p));
    if (choices || p->require_wireguard) {
        const char *args[]={WG_PATH,"show","interfaces",NULL};
        g_autofree char *output=NULL;
        if (!run(p,args,NULL,&output,p->require_wireguard ? error:NULL)) {
            if (!p->require_wireguard) return TRUE; /* Legacy interface state is already known. */
            p->vpn_up=FALSE;
            return FALSE;
        }
        g_auto(GStrv) names=g_strsplit_set(output ?: ""," \t\r\n",-1);
        if (p->require_wireguard)
            p->vpn_up=p->vpn_up && g_strv_contains((const char *const *)names,vpn_iface(p));
        if (choices) {
            GVariantBuilder list;
            g_variant_builder_init(&list,G_VARIANT_TYPE("as"));
            g_autoptr(GList) sorted=g_list_sort(g_hash_table_get_keys(routed),(GCompareFunc)g_strcmp0);
            for (GList *it=sorted;it;it=it->next)
                if (g_strv_contains((const char *const *)names,it->data))
                    g_variant_builder_add(&list,"s",(char *)it->data);
            *choices=g_variant_ref_sink(g_variant_builder_end(&list));
        }
    }
    return TRUE;
invalid:
    g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA,"无法解析 VPN 链路或路由状态"); return FALSE;
}
gboolean policy_probe_vpn(Policy *p,GError **error) {
    return policy_probe_interfaces(p,NULL,error);
}
static gboolean has_field(const char *line,const char *field,const char *value) {
    g_auto(GStrv) words=g_strsplit_set(line," \t\r\n",-1);
    for (guint i=0;words[i];i++) if (!strcmp(words[i],field)) {
        guint j=i+1; while (words[j] && !*words[j]) j++;
        if (words[j] && !strcmp(words[j],value)) return TRUE;
    }
    return FALSE;
}
static gboolean has_table(const char *text,const char *table) {
    g_auto(GStrv) lines=g_strsplit(text ?: "","\n",-1);
    for (guint i=0;lines[i];i++) if (has_field(lines[i],"table",table)) return TRUE;
    return FALSE;
}
static char *routes_for(const Policy *p,const Uplink *u,gboolean vpn,gboolean replace) {
    const char *table=vpn ? POLICY_VPN_TABLE:POLICY_TABLE;
    GString *s=g_string_new(NULL);
    if (replace) g_string_append_printf(s,"route flush table %s\n",table);
    g_string_append_printf(s,"route add unreachable default metric 42760 table %s\n",table);
    for (guint i=0;i<u->routes4->len;i++)
        g_string_append_printf(s,"route replace %s table %s\n",(char*)u->routes4->pdata[i],table);
    g_string_append_printf(s,"route replace %s/32 via %s dev %s onlink table %s\n",direct_server(p),u->gateway4,u->iface,table);
    if (vpn) {
        if (p->vpn_up) g_string_append_printf(s,"route add default dev %s metric 10 table %s\n",vpn_iface(p),table);
    } else g_string_append_printf(s,"route add default via %s dev %s onlink metric 10 table %s\n",u->gateway4,u->iface,table);
    return g_string_free(s,FALSE);
}
char *policy_route_script(const Uplink *u,int family) {
    Policy p={0};
    return family==4 ? routes_for(&p,u,FALSE,FALSE) : g_strdup("route add unreachable default metric 42760 table " POLICY_TABLE "\n");
}
static GHashTable *interfaces(GHashTable *clients) {
    GHashTable *out=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    GHashTableIter it; gpointer key; g_hash_table_iter_init(&it,clients);
    while (g_hash_table_iter_next(&it,&key,NULL)) {
        g_auto(GStrv) pair=g_strsplit(key,"/",2);
        g_hash_table_add(out,g_strdup(pair[0]));
    }
    return out;
}
static void append_set(GString *s,GHashTable *clients,const char *name,int mode) {
    g_string_append_printf(s," set %s { type ifname . ether_addr;",name);
    GHashTableIter it; gpointer key,value; gboolean first=TRUE;
    g_hash_table_iter_init(&it,clients);
    while (g_hash_table_iter_next(&it,&key,&value)) {
        if (mode && (value==POLICY_MODE_VPN ? 2:1)!=mode) continue;
        g_auto(GStrv) pair=g_strsplit(key,"/",2);
        g_string_append_printf(s,"%s\"%s\" . %s",first ? " elements = { ":", ",pair[0],pair[1]); first=FALSE;
    }
    if (!first) g_string_append(s," };");
    g_string_append(s," }\n");
}
static char *nft_script(const Policy *p,const Uplink *u,GHashTable *clients,gboolean replace,gboolean guard,GError **error) {
    const char *dns=p->direct_dns ?: u->direct_dns ?: u->gateway4;
    if (!valid_iface(u->iface) || !valid_iface(vpn_iface(p)) || !ipv4(u->gateway4) ||
        !ipv4(dns) || !ipv4(vpn_dns(p)) || !ipv4(direct_server(p)) || !strcmp(u->iface,vpn_iface(p))) goto invalid;
    GHashTableIter it; gpointer key; g_hash_table_iter_init(&it,clients);
    while (g_hash_table_iter_next(&it,&key,NULL)) {
        g_auto(GStrv) pair=g_strsplit(key,"/",2);
        if (!valid_iface(pair[0]) || !valid_mac(pair[1]) || !strcmp(pair[0],u->iface) || !strcmp(pair[0],vpn_iface(p))) goto invalid;
    }
    GString *s=g_string_new(NULL);
    if (replace) g_string_append(s,"delete table inet " POLICY_NFT "\n");
    g_string_append(s,"table inet " POLICY_NFT " {\n");
    append_set(s,clients,"managed",0); append_set(s,clients,"direct",1); append_set(s,clients,"vpn",2);
    g_string_append(s," chain mark_clients { type filter hook prerouting priority -150; policy accept;\n");
    g_string_append(s," iifname . ether saddr @direct meta nfproto ipv4 ct mark set 0x00000f41 meta mark set " POLICY_MARK "\n");
    g_string_append(s," iifname . ether saddr @vpn meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 ct mark set 0 meta mark set " POLICY_VPN_MARK " return\n");
    g_string_append_printf(s," iifname . ether saddr @vpn ip daddr %s ct mark set 0x00000f41 meta mark set " POLICY_MARK " return\n",direct_server(p));
    g_string_append(s," iifname . ether saddr @vpn meta nfproto ipv4 ct mark set 0 meta mark set " POLICY_VPN_MARK "\n }\n");
    /* Before NetworkManager's usual priority -100 DNS redirect. */
    g_string_append(s," chain dns_clients { type nat hook prerouting priority -101; policy accept;\n");
    for (int i=0;i<2;i++) {
        const char *proto=i ? "tcp":"udp";
        g_string_append_printf(s," iifname . ether saddr @direct %s dport 53 dnat ip to %s\n",proto,dns);
        g_string_append_printf(s," iifname . ether saddr @vpn %s dport 53 dnat ip to %s\n",proto,vpn_dns(p));
    }
    g_string_append(s," }\n chain forward_clients { type filter hook forward priority -5; policy accept;\n");
    if (guard) g_string_append(s," iifname . ether saddr @managed counter drop\n");
    else {
        g_string_append(s," iifname . ether saddr @managed meta nfproto ipv6 counter reject\n");
        for (guint i=0;i<u->routes4->len;i++) {
            g_auto(GStrv) route=g_strsplit(u->routes4->pdata[i]," dev ",2);
            g_string_append_printf(s," iifname . ether saddr @managed ip daddr %s oifname \"%s\" return\n",route[0],route[1]);
        }
        g_string_append_printf(s," iifname . ether saddr @managed ip daddr %s oifname \"%s\" return\n",direct_server(p),u->iface);
        g_string_append_printf(s," iifname . ether saddr @direct oifname \"%s\" return\n",u->iface);
        if (p->vpn_up) g_string_append_printf(s," iifname . ether saddr @vpn oifname \"%s\" return\n",vpn_iface(p));
        g_string_append(s," iifname . ether saddr @managed counter reject\n");
    }
    g_string_append(s," }\n chain nat_clients { type nat hook postrouting priority 99; policy accept;\n");
    g_string_append_printf(s," iifname . ether saddr @managed oifname \"%s\" masquerade\n",u->iface);
    g_string_append_printf(s," iifname . ether saddr @managed oifname \"%s\" masquerade\n }\n}\n",vpn_iface(p));
    return g_string_free(s,FALSE);
invalid:
    g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_ARGUMENT,"接口、DNS 或直连例外地址不合法"); return NULL;
}
char *policy_mode_script(const Policy *p,const Uplink *u,GHashTable *clients,gboolean replace,GError **error) {
    return nft_script(p,u,clients,replace,FALSE,error);
}
char *policy_nft_script(const Uplink *u,GHashTable *clients,gboolean replace,GError **error) {
    Policy p={0}; return policy_mode_script(&p,u,clients,replace,error);
}
static gboolean resource_conflict(Policy *p,int family,const char *resource,const char *detail,GError **error) {
    const char *name=family==4 ? "IPv4":(family==6 ? "IPv6":"nftables");
    g_autofree char *line=g_strndup(detail ?: "",512);
    if (p->request_id) g_message("request=%" G_GUINT64_FORMAT " phase=resource-conflict family=%s resource=%s detail=%s",p->request_id,name,resource,line);
    g_set_error(error,G_IO_ERROR,G_IO_ERROR_EXISTS,"策略路由资源冲突（%s，%s）：%s",name,resource,line);
    return FALSE;
}
/* Mullvad inserts its rules without fixed priorities. Do not race it by moving
 * our rules ever earlier. The exclusion mark already skips its VPN lookup;
 * VPN traffic may use its tunnel table, still constrained by our forward guard. */
static guint mullvad_rule_kind(const char *line,guint64 *priority) {
    if (!g_ascii_isdigit(*line)) return 0;
    char *end=NULL; *priority=g_ascii_strtoull(line,&end,10);
    if (*end!=':' || *priority==0 || *priority>=g_ascii_strtoull(POLICY_PRIORITY,NULL,10)) return 0;
    g_auto(GStrv) words=g_strsplit_set(end+1," \t\r\n",-1);
    g_autoptr(GString) body=g_string_new(NULL);
    for (guint i=0;words[i];i++) if (*words[i]) {
        if (body->len) g_string_append_c(body,' ');
        g_string_append(body,words[i]);
    }
    if (!strcmp(body->str,"from all lookup 254 suppress_prefixlength 0")) return 1;
    if (!strcmp(body->str,"not from all fwmark " POLICY_MARK " lookup " POLICY_MULLVAD_TABLE)) return 2;
    return 0;
}
static gboolean mullvad_table_safe(const char *routes,const char *vpn) {
    g_auto(GStrv) lines=g_strsplit(routes ?: "","\n",-1);
    for (guint i=0;lines[i];i++) {
        const char *line=g_strstrip(lines[i]);
        if (!has_field(line,"table",POLICY_MULLVAD_TABLE)) continue;
        if (g_str_has_prefix(line,"unreachable ") || g_str_has_prefix(line,"prohibit ") || g_str_has_prefix(line,"blackhole ")) continue;
        if (!g_str_has_prefix(line,"default ") || !has_field(line,"dev",vpn)) return FALSE;
        g_auto(GStrv) words=g_strsplit_set(line," \t",-1); guint devices=0;
        for (guint j=0;words[j];j++) {
            if (!strcmp(words[j],"dev")) devices++;
            if (!strcmp(words[j],"via") || !strcmp(words[j],"nexthop")) return FALSE;
        }
        if (devices!=1) return FALSE;
    }
    /* An empty table during disconnect is safe: our VPN table/guard blocks. */
    return TRUE;
}
static gboolean compatible_mullvad_rule(const char *line,char **lines) {
    guint64 priority=0; guint kind=mullvad_rule_kind(line,&priority);
    if (!kind || (kind==2 && priority<=1)) return FALSE;
    guint64 partner=kind==1 ? priority+1:priority-1;
    guint matches=0,partners=0;
    for (guint i=0;lines[i];i++) {
        guint64 other=0; guint type=mullvad_rule_kind(g_strstrip(lines[i]),&other);
        if (type==kind && other==priority) matches++;
        if (type==3-kind && other==partner) partners++;
    }
    return matches==1 && partners==1;
}
static gboolean preflight(Policy *p,GError **error) {
    g_autofree char *tables=NULL;
    const char *argv[]={NFT_PATH,"list","tables",NULL};
    if (!run(p,argv,NULL,&tables,error)) return FALSE;
    if (tables && strstr(tables,"table inet usb_vpn")) {
        g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_EXISTS,"usb-vpn 规则仍在生效；请先停用并按其文档清理，不能同时管理 USB 路由"); return FALSE;
    }
    if (tables && strstr(tables,"table inet " POLICY_NFT))
        return resource_conflict(p,0,"inet " POLICY_NFT,"已有同名表，当前实例未持有其所有权",error);
    gboolean mullvad=FALSE;
    g_auto(GStrv) table_lines=g_strsplit(tables ?: "","\n",-1);
    for (guint i=0;table_lines[i];i++) if (!strcmp(g_strstrip(table_lines[i]),"table inet mullvad")) mullvad=TRUE;
    for (int family=4;family<=6;family+=2) {
        g_autofree char *routes=NULL,*rules=NULL;
        if (!ip(p,family,"routes",NULL,&routes,error) || !ip(p,family,"rules",NULL,&rules,error)) return FALSE;
        g_auto(GStrv) route_lines=g_strsplit(routes ?: "","\n",-1);
        for (guint i=0;route_lines[i];i++) {
            const char *line=g_strstrip(route_lines[i]);
            if (has_field(line,"table",POLICY_TABLE)) return resource_conflict(p,family,"路由表 " POLICY_TABLE,line,error);
            if (has_field(line,"table",POLICY_VPN_TABLE)) return resource_conflict(p,family,"路由表 " POLICY_VPN_TABLE,line,error);
        }
        g_auto(GStrv) lines=g_strsplit(rules ?: "","\n",-1);
        for (guint i=0;lines[i];i++) {
            const char *line=g_strstrip(lines[i]);
            if (has_field(line,"lookup",POLICY_TABLE) || has_field(line,"lookup",POLICY_VPN_TABLE))
                return resource_conflict(p,family,"已有规则引用保留路由表",line,error);
            if (strstr(line,"0x4e4d")) return resource_conflict(p,family,"已有规则使用保留 mark",line,error);
            char *end=NULL; guint64 pref=g_ascii_strtoull(line,&end,10);
            if (end!=line && *end==':' && pref>0 && pref<=g_ascii_strtoull(POLICY_PRIORITY,NULL,10)) {
                if (mullvad && compatible_mullvad_rule(line,lines) && mullvad_table_safe(routes,vpn_iface(p))) {
                    if (p->request_id) g_message("request=%" G_GUINT64_FORMAT " phase=compatible-mullvad-rule family=IPv%d rule=%s",p->request_id,family,line);
                    continue;
                }
                return resource_conflict(p,family,"已有优先级 1–" POLICY_PRIORITY " 的策略规则",line,error);
            }
        }
    }
    return TRUE;
}
/* Recovery reads the interface journal written before installing any rules. */
static GHashTable *journal_interfaces(Policy *p,GError **error) {
    g_autofree char *text=NULL;
    if (!g_file_get_contents(p->journal,&text,NULL,error)) return NULL;
    GHashTable *out=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    g_auto(GStrv) lines=g_strsplit(text,"\n",-1);
    for (guint i=1;lines[i];i++) {
        if (!*lines[i]) continue;
        if (!valid_iface(lines[i])) { g_hash_table_unref(out); g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA,"恢复日志中的接口不合法"); return NULL; }
        g_hash_table_add(out,g_strdup(lines[i]));
    }
    return out;
}
static gboolean batch(Policy *p,int family,GString *s,GError **error) {
    return !s->len || ip(p,family,"batch",s->str,NULL,error);
}
static void rule_command_at(GString *s,const char *op,const char *priority,const char *iface,gboolean vpn) {
    g_string_append_printf(s,"rule %s priority %s iif %s fwmark %s lookup %s\n",op,priority,iface,vpn ? POLICY_VPN_MARK:POLICY_MARK,vpn ? POLICY_VPN_TABLE:POLICY_TABLE);
}
static void rule_command(GString *s,const char *op,const char *iface,gboolean vpn) {
    rule_command_at(s,op,POLICY_PRIORITY,iface,vpn);
}
gboolean policy_cleanup(Policy *p,GError **error) {
    if (!p->owned) return TRUE;
    p->cleanup_pending=TRUE;
    g_autoptr(GHashTable) shares=journal_interfaces(p,error); if (!shares) return FALSE;
    const char *list[]={NFT_PATH,"list","tables",NULL}; g_autofree char *tables=NULL;
    if (!run(p,list,NULL,&tables,error)) return FALSE;
    if (strstr(tables ?: "","table inet " POLICY_NFT)) {
        const char *del[]={NFT_PATH,"delete","table","inet",POLICY_NFT,NULL};
        if (!run(p,del,NULL,NULL,error)) return FALSE;
    }
    for (int f=4;f<=6;f+=2) {
        g_autofree char *rules=NULL;
        if (!ip(p,f,"rules",NULL,&rules,error)) return FALSE;
        g_autoptr(GString) commands=g_string_new(NULL);
        /* Delete only exact owned selectors; tolerate partially applied batches. */
        g_auto(GStrv) lines=g_strsplit(rules ?: "","\n",-1);
        GHashTableIter it; gpointer key; g_hash_table_iter_init(&it,shares);
        while (g_hash_table_iter_next(&it,&key,NULL)) {
            for (guint i=0;lines[i];i++) for (int v=0;v<2;v++) {
                const char *line=g_strstrip(lines[i]);
                const char *priority=g_str_has_prefix(line,POLICY_PRIORITY ":") ? POLICY_PRIORITY :
                    (g_str_has_prefix(line,POLICY_LEGACY_PRIORITY ":") ? POLICY_LEGACY_PRIORITY:NULL);
                if (priority && has_field(line,"iif",key) && has_field(line,"fwmark",v ? POLICY_VPN_MARK:POLICY_MARK) && has_field(line,"lookup",v ? POLICY_VPN_TABLE:POLICY_TABLE))
                    rule_command_at(commands,"del",priority,key,v);
            }
        }
        /* Also recover the previous release's unscoped rule. */
        for (guint i=0;lines[i];i++) {
            const char *line=g_strstrip(lines[i]);
            if (g_str_has_prefix(line,POLICY_LEGACY_PRIORITY ":") && has_field(line,"fwmark","0x4e4d0000/0xffff0000") && has_field(line,"lookup",POLICY_TABLE))
                g_string_append(commands,"rule del priority " POLICY_LEGACY_PRIORITY " fwmark 0x4e4d0000/0xffff0000 lookup " POLICY_TABLE "\n");
        }
        if (!batch(p,f,commands,error)) return FALSE;
        g_autofree char *routes=NULL;
        if (!ip(p,f,"routes",NULL,&routes,error)) return FALSE;
        g_string_truncate(commands,0);
        if (has_table(routes,POLICY_TABLE)) g_string_append(commands,"route flush table " POLICY_TABLE "\n");
        if (g_hash_table_size(shares) && has_table(routes,POLICY_VPN_TABLE)) g_string_append(commands,"route flush table " POLICY_VPN_TABLE "\n");
        if (!batch(p,f,commands,error)) return FALSE;
    }
    if (g_unlink(p->journal)<0 && g_file_test(p->journal,G_FILE_TEST_EXISTS)) {
        g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_FAILED,"无法移除恢复日志"); return FALSE;
    }
    p->owned=FALSE; p->cleanup_pending=FALSE;
    g_clear_pointer(&p->applied,g_free);
    return TRUE;
}
gboolean policy_recover(Policy *p,GError **error) {
    p->owned=g_file_test(p->journal,G_FILE_TEST_EXISTS); return policy_cleanup(p,error);
}
gboolean policy_apply(Policy *p,const Uplink *u,GHashTable *clients,GError **error) {
    if (!g_hash_table_size(clients)) return policy_cleanup(p,error);
    if (p->cleanup_pending) { g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_BUSY,"上次清理尚未完成，请稍后重试"); return FALSE; }
    g_autofree char *script=policy_mode_script(p,u,clients,p->owned,error); if (!script) return FALSE;
    g_autofree char *direct=routes_for(p,u,FALSE,TRUE),*vpn=routes_for(p,u,TRUE,TRUE);
    g_autofree char *canonical=policy_mode_script(p,u,clients,TRUE,error);
    if (!canonical) return FALSE;
    g_autofree char *signature=g_strconcat(canonical,direct,vpn,NULL);
    if (!g_strcmp0(p->applied,signature)) {
        if (p->request_id) g_message("request=%" G_GUINT64_FORMAT " policy=unchanged cached=true",p->request_id);
        return TRUE;
    }
    const char *check[]={NFT_PATH,"--check","-f","-",NULL},*apply[]={NFT_PATH,"-f","-",NULL};
    if (!p->owned && !preflight(p,error)) return FALSE;
    if (!run(p,check,script,NULL,error)) return FALSE;
    g_autoptr(GHashTable) shares=interfaces(clients);
    g_autoptr(GHashTable) old=p->owned ? journal_interfaces(p,error) : g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    if (!old) return FALSE;
    GHashTableIter it; gpointer key; g_hash_table_iter_init(&it,shares);
    g_autoptr(GString) journal=g_string_new("nmctl policy v2\n");
    /* Keep all previously installed interface rules in the recovery journal. */
    while (g_hash_table_iter_next(&it,&key,NULL)) if (!g_hash_table_contains(old,key)) g_hash_table_add(old,g_strdup(key));
    g_hash_table_iter_init(&it,old);
    while (g_hash_table_iter_next(&it,&key,NULL)) g_string_append_printf(journal,"%s\n",(char*)key);
    if (!g_file_set_contents(p->journal,journal->str,-1,error)) return FALSE;
    gboolean initial=!p->owned; p->owned=TRUE;
    g_autofree char *rules=NULL,*final=NULL,*current_routes=NULL,*install_direct=NULL,*install_vpn=NULL;
    g_autoptr(GString) commands=NULL;
    g_autofree char *guard=nft_script(p,u,clients,!initial,TRUE,error);
    if (p->request_id) g_message("request=%" G_GUINT64_FORMAT " phase=install-guard initial=%d",p->request_id,initial);
    if (!guard || !run(p,apply,guard,NULL,error)) goto failed;
    /* A guard remains installed if an update fails: never silently fall back. */
    if (!ip(p,4,"routes",NULL,&current_routes,error)) goto failed;
    install_direct=routes_for(p,u,FALSE,has_table(current_routes,POLICY_TABLE));
    install_vpn=routes_for(p,u,TRUE,has_table(current_routes,POLICY_VPN_TABLE));
    if (!ip(p,4,"batch",install_direct,NULL,error) || !ip(p,4,"batch",install_vpn,NULL,error)) goto failed;
    if (!ip(p,4,"rules",NULL,&rules,error)) goto failed;
    commands=g_string_new(NULL);
    g_hash_table_iter_init(&it,old);
    while (g_hash_table_iter_next(&it,&key,NULL)) for (int v=0;v<2;v++) {
        gboolean found=FALSE; g_auto(GStrv) lines=g_strsplit(rules ?: "","\n",-1);
        for (guint i=0;lines[i];i++) {
            if (g_str_has_prefix(g_strstrip(lines[i]),POLICY_PRIORITY ":") && has_field(lines[i],"iif",key) && has_field(lines[i],"fwmark",v ? POLICY_VPN_MARK:POLICY_MARK) && has_field(lines[i],"lookup",v ? POLICY_VPN_TABLE:POLICY_TABLE)) found=TRUE;
        }
        if (!found) rule_command(commands,"add",key,v);
    }
    if (!batch(p,4,commands,error)) goto failed;
    for (guint i=0;p->reset_sources && i<p->reset_sources->len;i++) {
        const char *address=p->reset_sources->pdata[i];
        if (!ipv4(address)) { g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_ARGUMENT,"连接清理地址不合法"); goto failed; }
        const char *clear[]={"/usr/sbin/conntrack","-D","-f","ipv4","-s",address,NULL};
        GError *e=NULL;
        if (!run(p,clear,NULL,NULL,&e)) {
            if (e && strstr(e->message,"0 flow entries")) g_clear_error(&e);
            else { g_propagate_error(error,e); goto failed; }
        }
    }
    final=policy_mode_script(p,u,clients,TRUE,error);
    if (p->request_id) g_message("request=%" G_GUINT64_FORMAT " phase=install-final-rules",p->request_id);
    if (!final || !run(p,apply,final,NULL,error)) goto failed;
    g_free(p->applied); p->applied=g_steal_pointer(&signature); return TRUE;
failed:
    if (p->request_id) g_message("request=%" G_GUINT64_FORMAT " phase=apply-failed initial=%d cleanup=%s",p->request_id,initial,initial ? "rollback":"preserve-guard");
    g_clear_pointer(&p->applied,g_free);
    if (initial) {
        GError *cleanup_error=NULL;
        if (!policy_cleanup(p,&cleanup_error)) { g_prefix_error(error,"回滚未完成（%s）；",cleanup_error->message); g_error_free(cleanup_error); }
    } else g_prefix_error(error,"更新未完成，现有保护规则已保留；请重试。 ");
    return FALSE;
}
