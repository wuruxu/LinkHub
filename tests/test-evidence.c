#define _GNU_SOURCE
#include "observe.h"
#include "exitprobe.h"
#include "status.h"
#include "netns.h"
#include <curl/curl.h>
#include <glib/gstdio.h>
#include <arpa/nameser.h>
#include <resolv.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <arpa/inet.h>
#include <sched.h>
#include <signal.h>
#include <poll.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>

static GVariant *route(const char *mode,const char *v4,const char *v6,gint64 sampled,gint64 until) {
    GVariantBuilder b; g_variant_builder_init(&b,G_VARIANT_TYPE_VARDICT);
    g_variant_builder_add(&b,"{sv}","Mode",g_variant_new_string("vpn")); /* must never be trusted */
    if (mode) g_variant_builder_add(&b,"{sv}","ObservedMode",g_variant_new_string(mode));
    if (v4) g_variant_builder_add(&b,"{sv}","Observed4",g_variant_new_string(v4));
    if (v6) g_variant_builder_add(&b,"{sv}","Observed6",g_variant_new_string(v6));
    g_variant_builder_add(&b,"{sv}","ObservationSampledAt",g_variant_new_int64(sampled));
    g_variant_builder_add(&b,"{sv}","ObservationValidUntil",g_variant_new_int64(until));
    return g_variant_ref_sink(g_variant_builder_end(&b));
}
static void service_status(void) {
    g_autoptr(JsonParser) state=json_parser_new();
    const char *data=
        "{\"service_settings\":{\"usb\":{\"Google\":false},\"default\":{\"Google\":true}},\"devices\":{"
        "\"a\":{\"service_profile\":\"usb\",\"mode\":\"direct\",\"ready\":true,\"attached\":true,\"enabled_services\":[\"Google\"]},"
        "\"b\":{\"service_profile\":\"usb\",\"mode\":\"direct\",\"ready\":true,\"attached\":true,\"enabled_services\":[]},"
        "\"c\":{\"service_profile\":\"usb\",\"mode\":\"direct\",\"ready\":false,\"attached\":true,\"enabled_services\":[]},"
        "\"d\":{\"service_profile\":\"default\",\"mode\":\"vpn\",\"ready\":true,\"attached\":true,\"enabled_services\":[\"Google\"]}}}";
    g_assert_true(json_parser_load_from_data(state,data,-1,NULL));
    g_autoptr(GVariant) status=g_variant_ref_sink(netns_service_status(state));
    g_autoptr(GVariant) expected=g_variant_ref_sink(g_variant_new_parsed(
        "[('usb','Google',false,uint32 1,uint32 2,uint32 3),('default','Google',true,uint32 0,uint32 0,uint32 0)]"));
    g_assert_true(g_variant_equal(status,expected));
    g_assert_true(json_parser_load_from_data(state,"{\"devices\":{}}",-1,NULL));
    g_assert_null(netns_service_status(state));
}

static void display_evidence(void) {
    gint64 now=100*G_USEC_PER_SEC;
    g_autoptr(GVariant) old=route(NULL,NULL,NULL,0,0);
    g_assert_cmpstr(status_observed_mode(old,now),==,"unknown");
    g_assert_cmpstr(status_observed_mode(NULL,now),==,"unknown");
    g_autoptr(GVariant) current=route("vpn","vpn","unknown",now,now+30*G_USEC_PER_SEC);
    g_assert_cmpstr(status_observed_mode(current,now),==,"vpn");
    g_assert_cmpstr(status_observed_mode(current,now-1),==,"unknown");
    g_assert_cmpstr(status_observed_mode(current,now+10*G_USEC_PER_SEC),==,"unknown");
    g_autoptr(GVariant) expired=route("vpn","vpn","unknown",now,now);
    g_assert_cmpstr(status_observed_mode(expired,now),==,"unknown");
    ExitProbe p={.ok=TRUE,.at=now,.ip=g_strdup("1.1.1.1")};
    g_autoptr(GVariant) good=g_variant_ref_sink(exit_probe_variant(&p,now));
    g_assert_true(status_device_exit_verified(current,good,NULL,now));
    g_assert_false(status_device_exit_verified(current,NULL,good,now));
    g_assert_false(status_device_exit_verified(old,good,good,now));
    g_autoptr(GVariant) dual=route("vpn","vpn","vpn",now,now+30*G_USEC_PER_SEC);
    g_assert_false(status_device_exit_verified(dual,good,NULL,now));
    g_assert_true(status_device_exit_verified(dual,good,good,now));
    g_assert_false(status_exit_verified(good,now+20*G_USEC_PER_SEC));
    g_autoptr(GVariant) mixed=route("mixed","vpn","direct",now,now+30*G_USEC_PER_SEC);
    g_assert_false(status_device_exit_verified(mixed,good,good,now));
    exit_probe_clear(&p);
}
static void responses(void) {
    ExitProbe p={0}; GError *error=NULL;
    const char *bad[]={"{}","[]","{\"ip\":\"1.1.1.1\",\"mullvad_exit_ip\":\"true\"}","{\"ip\":\"1.1.1.1\",\"mullvad_exit_ip\":false}","{\"ip\":\"10.64.0.1\",\"mullvad_exit_ip\":true}","{\"ip\":\"2606:4700:4700::1111\",\"mullvad_exit_ip\":true}","{broken",NULL};
    for (guint i=0;bad[i];i++) {
        g_assert_true(exit_probe_parse(&p,"{\"ip\":\"1.1.1.1\",\"mullvad_exit_ip\":true}",4,&error)); g_assert_no_error(error);
        g_assert_false(exit_probe_parse(&p,bad[i],4,&error)); g_assert_nonnull(error); g_assert_false(p.ok); g_clear_error(&error);
    }
    g_assert_true(exit_probe_parse(&p,"{\"ip\":\"2606:4700:4700::1111\",\"mullvad_exit_ip\":true}",6,&error)); g_assert_no_error(error);
    exit_probe_clear(&p);
}
static void dns_response(void) {
    guint8 packet[512]; int n=res_mkquery(ns_o_query,"ipv4.am.i.mullvad.net",ns_c_in,ns_t_a,NULL,0,NULL,packet,sizeof packet);
    g_assert_cmpint(n,>,12); packet[0]=0x12; packet[1]=0x34; packet[2]=0x81; packet[3]=0x80; packet[6]=0; packet[7]=1;
    const guint8 answer[]={0xc0,0x0c,0,1,0,1,0,0,0,10,0,4,1,1,1,1}; memcpy(packet+n,answer,sizeof answer); n+=sizeof answer;
    GError *error=NULL;
    g_autofree char *ip=exit_probe_dns_answer(packet,n,0x1234,4,&error); g_assert_no_error(error); g_assert_cmpstr(ip,==,"1.1.1.1");
    for (int len=0;len<n;len++) { g_assert_null(exit_probe_dns_answer(packet,len,0x1234,4,&error)); g_assert_nonnull(error); g_clear_error(&error); }
    g_assert_null(exit_probe_dns_answer(packet,n,0x1235,4,&error)); g_clear_error(&error);
    g_assert_null(exit_probe_dns_answer(packet,n,0x1234,6,&error)); g_clear_error(&error);
    packet[2]|=2; g_assert_null(exit_probe_dns_answer(packet,n,0x1234,4,&error)); g_clear_error(&error);
}
static void public_addresses(void) {
    const char *bad[]={"127.0.0.1","10.42.0.2","192.168.1.1","169.254.1.1","100.64.1.1","224.0.0.1","::1","fe80::1","fd00::1","::ffff:1.1.1.1","2001:db8::1","bad",NULL};
    for (guint i=0;bad[i];i++) g_assert_false(observed_public_address(bad[i]));
    g_assert_true(observed_public_address("1.1.1.1")); g_assert_true(observed_public_address("2606:4700:4700::1111"));
}
static void nonexistent_interface(void) {
    g_autoptr(GError) error=NULL;
    g_assert_false(exit_probe_check_dns("no-nmctl-vpn","10.64.0.1",&error));
    g_assert_nonnull(error);
    ExitProbe p={0}; exit_probe_run(&p,"no-nmctl-vpn","10.64.0.1",4);
    g_assert_false(p.ok); g_assert_null(p.ip); g_assert_nonnull(p.detail); exit_probe_clear(&p);
}
static void command(const char *line) {
    char **args=NULL; GError *error=NULL; g_assert_true(g_shell_parse_argv(line,NULL,&args,&error));
    if (!policy_run((const char *const*)args,NULL,NULL,&error,NULL)) g_error("%s: %s",line,error->message);
    g_strfreev(args);
}
static void nft(const char *rules) {
    const char *args[]={"/usr/sbin/nft","-f","-",NULL}; GError *error=NULL;
    if (!policy_run(args,rules,NULL,&error,NULL)) g_error("nft: %s",error->message);
}
static pid_t child_namespace(int *gate) {
    int pipes[2],ready[2]; g_assert_cmpint(pipe(pipes),==,0); g_assert_cmpint(pipe(ready),==,0);
    pid_t pid=fork(); g_assert_cmpint(pid,>=,0);
    if (!pid) {
        prctl(PR_SET_PDEATHSIG,SIGKILL);
        close(pipes[1]); close(ready[0]); if (unshare(CLONE_NEWNET)<0) _exit(101);
        if (write(ready[1],"y",1)!=1) _exit(102);
        close(ready[1]);
        char mode; if (read(pipes[0],&mode,1)!=1) _exit(103);
        fcntl(pipes[0],F_SETFL,O_NONBLOCK);
        int fd=socket(AF_INET,SOCK_DGRAM,0); if (fd<0) _exit(104);
        int fd6=socket(AF_INET6,SOCK_DGRAM,0); if (fd6<0) _exit(106);
        struct sockaddr_in address={.sin_family=AF_INET,.sin_port=htons(18080)};
        struct sockaddr_in6 address6={.sin6_family=AF_INET6,.sin6_port=htons(18080)};
        inet_pton(AF_INET,"8.8.8.8",&address.sin_addr);
        inet_pton(AF_INET6,"2606:4700:4700::1111",&address6.sin6_addr);
        if (mode=='s') {
            if (bind(fd,(void*)&address,sizeof address)<0) _exit(105);
            if (bind(fd6,(void*)&address6,sizeof address6)<0) _exit(107);
            char data[64]; struct sockaddr_storage peer;
            for (;;) {
                struct pollfd sockets[2]={{.fd=fd,.events=POLLIN},{.fd=fd6,.events=POLLIN}};
                if (poll(sockets,2,-1)<=0) continue;
                for (int j=0;j<2;j++) if (sockets[j].revents & POLLIN) {
                    socklen_t len=sizeof peer; ssize_t n=recvfrom(sockets[j].fd,data,sizeof data,0,(void*)&peer,&len);
                    if (n>0) sendto(sockets[j].fd,data,n,0,(void*)&peer,len);
                }
            }
        } else {
            gboolean ipv6=FALSE;
            for (;;) {
                if (read(pipes[0],&mode,1)==1 && mode=='6') ipv6=TRUE;
                sendto(fd,"probe",5,0,(void*)&address,sizeof address);
                if (ipv6) sendto(fd6,"probe6",6,0,(void*)&address6,sizeof address6);
                usleep(50000);
            }
        }
        _exit(0);
    }
    close(pipes[0]); close(ready[1]); char ok; g_assert_cmpint(read(ready[0],&ok,1),==,1); close(ready[0]); *gate=pipes[1]; return pid;
}
static void ns_command(pid_t pid,const char *cmd) { g_autofree char *line=g_strdup_printf("nsenter -t %ld -n %s",(long)pid,cmd); command(line); }
static GVariant *sample(Observer *o,GPtrArray *clients) {
    g_autoptr(GVariant) list=observer_snapshot(o,clients,g_get_monotonic_time()); return g_variant_get_child_value(list,0);
}
static void expect_field(Observer *o,GPtrArray *clients,const char *field,const char *expected) {
    for (int i=0;i<60;i++) {
        g_autoptr(GVariant) entry=sample(o,clients); const char *mode=NULL; g_variant_lookup(entry,field,"&s",&mode);
        if (!g_strcmp0(mode,expected)) return;
        if (i==59) {
            const char *neighbors[]={"/usr/sbin/ip","neigh","show",NULL};
            const char *connections[]={"/usr/sbin/conntrack","-L","-f","ipv4",NULL};
            char *debug=NULL;
            if (policy_run(neighbors,NULL,&debug,NULL,NULL)) g_test_message("neighbors: %s",debug);
            g_free(debug); debug=NULL;
            if (policy_run(connections,NULL,&debug,NULL,NULL)) g_test_message("connections: %s",debug);
            g_free(debug);
            g_autofree char *text=g_variant_print(entry,TRUE); g_error("expected %s, got %s",expected,text);
        }
        g_usleep(50000);
    }
}
static void expect_mode(Observer *o,GPtrArray *clients,const char *expected) { expect_field(o,clients,"ObservedMode",expected); }
static void kernel_observer(void) {
    if (!g_getenv("NMCTL_KERNEL_TEST")) { g_test_skip("requires isolated unshare -Urn namespace"); return; }
    g_autofree char *self=g_file_read_link("/proc/self/ns/net",NULL);
    g_assert_nonnull(g_getenv("NMCTL_PARENT_NETNS")); g_assert_cmpstr(self,!=,g_getenv("NMCTL_PARENT_NETNS")); g_assert_cmpuint(geteuid(),==,0);
    int client_gate,server_gate; pid_t client=child_namespace(&client_gate),server=child_namespace(&server_gate);
    command("ip link add lan0 type veth peer name client0");
    command("ip link add wan0 type veth peer name server0");
    command("ip link add wg-test type veth peer name tunnel0");
    g_autofree char *move1=g_strdup_printf("ip link set client0 netns %ld",(long)client); command(move1);
    g_autofree char *move2=g_strdup_printf("ip link set server0 netns %ld",(long)server); command(move2);
    g_autofree char *move3=g_strdup_printf("ip link set tunnel0 netns %ld",(long)server); command(move3);
    command("ip addr add 10.42.0.1/24 dev lan0"); command("ip link set lan0 up");
    command("ip addr add 192.0.2.1/24 dev wan0"); command("ip link set wan0 up");
    command("ip addr add 192.0.3.1/24 dev wg-test"); command("ip link set wg-test up");
    command("ip route add 8.8.8.8/32 via 192.0.2.2 dev wan0");
    command("/usr/sbin/sysctl -q -w net.ipv4.ip_forward=1");
    ns_command(client,"ip link set client0 address 02:11:22:33:44:55"); ns_command(client,"ip link set client0 up");
    ns_command(client,"ip addr add 10.42.0.2/24 dev client0"); ns_command(client,"ip route add default via 10.42.0.1");
    ns_command(server,"ip link set lo up"); ns_command(server,"ip addr add 8.8.8.8/32 dev lo");
    ns_command(server,"ip addr add 192.0.2.2/24 dev server0"); ns_command(server,"ip link set server0 up");
    ns_command(server,"ip link set tunnel0 address 02:aa:bb:cc:dd:ee");
    ns_command(server,"ip addr add 192.0.3.2/24 dev tunnel0"); ns_command(server,"ip link set tunnel0 up");
    command("/usr/sbin/sysctl -q -w net.ipv6.conf.all.forwarding=1");
    command("ip -6 addr add fd00:1::1/64 dev lan0 nodad");
    command("ip -6 addr add fd00:2::1/64 dev wan0 nodad");
    command("ip -6 addr add fd00:3::1/64 dev wg-test nodad");
    command("ip -6 route add 2606:4700:4700::1111/128 via fd00:2::2 dev wan0");
    ns_command(client,"ip -6 addr add fd00:1::2/64 dev client0 nodad"); ns_command(client,"ip -6 route add default via fd00:1::1");
    ns_command(server,"ip -6 addr add fd00:2::2/64 dev server0 nodad");
    ns_command(server,"ip -6 addr add fd00:3::2/64 dev tunnel0 nodad");
    ns_command(server,"ip -6 addr add 2606:4700:4700::1111/128 dev lo nodad");
    nft("table inet test_nat { chain out { type nat hook postrouting priority srcnat; policy accept; oifname { \"wan0\", \"wg-test\" } masquerade; }; }\n");
    g_autofree char *dir=g_dir_make_tmp("nmctl-observation-XXXXXX",NULL),*journal=g_build_filename(dir,"owned",NULL);
    Observer *o=observer_new(policy_run,NULL,journal); GError *error=NULL;
    GPtrArray *clients=g_ptr_array_new_with_free_func((GDestroyNotify)client_free);
    Client *c=g_new0(Client,1); c->iface=g_strdup("lan0"); c->mac=g_strdup("02:11:22:33:44:55"); g_ptr_array_add(clients,c);
    g_assert_true(observer_update(o,clients,"wan0","wg-test","8.155.139.254",1,"test",&error)); g_assert_no_error(error);
    expect_mode(o,clients,"unknown");
    g_assert_cmpint(write(server_gate,"s",1),==,1); close(server_gate);
    g_assert_cmpint(write(client_gate,"c",1),==,1);
    expect_mode(o,clients,"direct");
    guint64 before=observer_serial(o);
    g_assert_true(observer_update(o,clients,"wan0","wg-test","8.155.139.254",1,"test",&error)); g_assert_no_error(error);
    g_assert_cmpuint(observer_serial(o),==,before);
    nft("flush chain inet nmctl_observe entry\n");
    g_assert_true(observer_update(o,clients,"wan0","wg-test","8.155.139.254",1,"test",&error)); g_assert_no_error(error);
    g_assert_cmpuint(observer_serial(o),>,before); expect_mode(o,clients,"direct");
    /* Same conntrack entry migrates to a second egress: must become mixed. */
    command("ip route replace 8.8.8.8/32 via 192.0.3.2 dev wg-test");
    expect_mode(o,clients,"mixed");
    g_assert_true(observer_update(o,clients,"wan0","wg-test","8.155.139.254",2,"test",&error)); g_assert_no_error(error);
    command("/usr/sbin/conntrack -D -s 10.42.0.2");
    expect_mode(o,clients,"vpn");
    /* IPv4 VPN must not conceal an IPv6 direct path. */
    g_assert_cmpint(write(client_gate,"6",1),==,1); close(client_gate);
    expect_field(o,clients,"Observed6","direct");
    expect_mode(o,clients,"mixed");
    command("ip -6 route replace 2606:4700:4700::1111/128 via fd00:3::2 dev wg-test");
    /* A route replacement can already invalidate masqueraded IPv6 entries. */
    const char *clear6[]={"/usr/sbin/conntrack","-D","-f","ipv6","-s","fd00:1::2",NULL};
    if (!policy_run(clear6,NULL,NULL,&error,NULL)) {
        g_assert_nonnull(strstr(error->message,"0 flow entries have been deleted")); g_clear_error(&error);
    }
    g_assert_true(observer_update(o,clients,"wan0","wg-test","8.155.139.254",3,"test",&error)); g_assert_no_error(error);
    expect_field(o,clients,"Observed6","vpn");
    expect_mode(o,clients,"vpn");
    g_autoptr(GVariant) dual=sample(o,clients); const char *six=NULL;
    g_assert_true(g_variant_lookup(dual,"Observed6","&s",&six)); g_assert_cmpstr(six,==,"vpn");
    observer_gap(o,g_get_monotonic_time()); expect_mode(o,clients,"unknown");
    /* A later postrouting drop must not become a verified path. */
    nft("table inet test_drop { chain out { type filter hook postrouting priority 301; policy accept; iifname \"lan0\" drop; }; }\n");
    g_assert_true(observer_update(o,clients,"wan0","wg-test","8.155.139.254",4,"test",&error)); g_assert_no_error(error);
    expect_mode(o,clients,"pending");
    /* The DNS request for an active probe must not escape through wan0. */
    nft("add counter inet test_drop leaked\nadd chain inet test_drop local { type filter hook output priority 0; policy accept; }\nadd rule inet test_drop local oifname \"wan0\" tcp dport { 53, 443 } counter name leaked\n");
    ExitProbe p={0}; exit_probe_run(&p,"wg-test","192.0.2.2",4); g_assert_false(p.ok); exit_probe_clear(&p);
    const char *counter[]={"/usr/sbin/nft","list","counter","inet","test_drop","leaked",NULL}; char *out=NULL;
    g_assert_true(policy_run(counter,NULL,&out,&error,NULL)); g_assert_no_error(error); g_assert_nonnull(strstr(out,"packets 0 bytes 0")); g_free(out);
    /* Actual forwarding with Mullvad's earlier 95/96 pair, not just route-get. */
    nft("delete table inet test_drop\ndelete table inet test_nat\nadd table inet mullvad\n");
    command("ip route del 8.8.8.8/32"); command("ip route add default via 192.0.2.2 dev wan0");
    command("ip route add default dev wg-test table 1836018789");
    /* veth needs L2 resolution; a real WireGuard interface is point-to-point. */
    command("ip neigh replace 8.8.8.8 lladdr 02:aa:bb:cc:dd:ee dev wg-test nud permanent");
    command("ip rule add priority 95 lookup main suppress_prefixlength 0");
    command("ip rule add priority 96 not fwmark 0x6d6f6c65 lookup 1836018789");
    g_autofree char *policy_journal=g_build_filename(dir,"policy",NULL);
    Policy policy={.runner=policy_run,.journal=policy_journal,.vpn_iface="wg-test",.vpn_up=TRUE};
    Uplink uplink={.iface="wan0",.gateway4="192.0.2.2",.routes4=g_ptr_array_new(),.routes6=g_ptr_array_new()};
    g_ptr_array_add(uplink.routes4,"10.42.0.0/24 dev lan0"); g_ptr_array_add(uplink.routes4,"192.0.2.0/24 dev wan0");
    g_autoptr(GHashTable) modes=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    const char *device="lan0/02:11:22:33:44:55";
    g_hash_table_insert(modes,g_strdup(device),GINT_TO_POINTER(1));
    policy.reset_sources=g_ptr_array_new(); g_ptr_array_add(policy.reset_sources,"10.42.0.2");
    g_assert_true(policy_apply(&policy,&uplink,modes,&error)); g_assert_no_error(error);
    g_assert_true(observer_update(o,clients,"wan0","wg-test","8.155.139.254",5,"policy-direct",&error)); g_assert_no_error(error);
    expect_mode(o,clients,"direct");
    g_hash_table_replace(modes,g_strdup(device),POLICY_MODE_VPN);
    g_assert_true(policy_apply(&policy,&uplink,modes,&error)); g_assert_no_error(error);
    g_assert_true(observer_update(o,clients,"wan0","wg-test","8.155.139.254",6,"policy-vpn",&error)); g_assert_no_error(error);
    expect_mode(o,clients,"vpn");
    /* A specific main-table route must not leak VPN-selected traffic to WAN. */
    command("ip route add 8.8.8.8/32 via 192.0.2.2 dev wan0");
    g_assert_true(observer_update(o,clients,"wan0","wg-test","8.155.139.254",7,"policy-guard",&error)); g_assert_no_error(error);
    g_usleep(250000); expect_mode(o,clients,"unknown");
    const char *guard[]={"/usr/sbin/nft","list","chain","inet","nmctl_bypass","forward_clients",NULL};
    g_assert_true(policy_run(guard,NULL,&out,&error,NULL)); g_assert_no_error(error);
    g_assert_true(g_regex_match_simple("iifname \\. ether saddr @managed counter packets [1-9][0-9]* bytes [0-9]+ reject",out,0,0)); g_free(out);
    g_assert_true(policy_cleanup(&policy,&error)); g_assert_no_error(error);
    g_ptr_array_unref(policy.reset_sources); g_ptr_array_unref(uplink.routes4); g_ptr_array_unref(uplink.routes6);
    g_assert_true(observer_cleanup(o,&error)); g_assert_no_error(error); observer_free(o);
    g_assert_false(g_file_test(journal,G_FILE_TEST_EXISTS));
    nft("create table inet nmctl_observe { comment \"foreign\"; }\n");
    o=observer_new(policy_run,NULL,journal);
    g_assert_false(observer_update(o,clients,"wan0","wg-test","8.155.139.254",1,"test",&error));
    g_assert_error(error,G_IO_ERROR,G_IO_ERROR_EXISTS); g_clear_error(&error);
    g_assert_true(observer_cleanup(o,&error)); g_assert_no_error(error); observer_free(o);
    const char *foreign[]={"/usr/sbin/nft","list","table","inet","nmctl_observe",NULL};
    g_assert_true(policy_run(foreign,NULL,&out,&error,NULL)); g_assert_no_error(error); g_assert_nonnull(strstr(out,"foreign")); g_free(out);
    kill(client,SIGTERM); kill(server,SIGTERM); waitpid(client,NULL,0); waitpid(server,NULL,0);
    g_ptr_array_unref(clients); g_rmdir(dir);
}
typedef struct { Observer *observer; gint done; } ConcurrentEvidence;
static gpointer concurrent_records(gpointer data) {
    ConcurrentEvidence *c=data;
    ObservedPacket packet={.flow="race",.device="wlan0/02:11:22:33:44:55",.ingress="wlan0",.family=4,.entry=TRUE};
    while (!g_atomic_int_get(&c->done)) {
        observer_record(c->observer,&packet,g_get_monotonic_time());
        observer_forget_device(c->observer,packet.device,g_get_monotonic_time());
    }
    return NULL;
}
static void concurrent_reset(void) {
    Observer *o=observer_new(policy_run,NULL,"/unused"); ConcurrentEvidence c={.observer=o};
    GThread *thread=g_thread_new("evidence-test",concurrent_records,&c);
    for (int i=0;i<2000;i++) observer_unavailable(o,"test reset");
    g_atomic_int_set(&c.done,1); g_thread_join(thread);
    g_assert_cmpuint(observer_serial(o),==,2000); observer_free(o);
}
static void pending_modes(void) {
    g_autoptr(GHashTable) desired=g_hash_table_new(g_str_hash,g_str_equal);
    g_hash_table_insert(desired,"wifi/02:11:22:33:44:55",GINT_TO_POINTER(1));
    g_hash_table_insert(desired,"wired/02:11:22:33:44:66",POLICY_MODE_VPN);
    g_autoptr(GHashTable) empty=netns_applied_modes(NULL);
    g_assert_cmpuint(netns_pending_count(desired,empty),==,2);
    g_autoptr(JsonParser) parser=json_parser_new();
    g_assert_true(json_parser_load_from_data(parser,"{\"devices\":{\"wifi/02:11:22:33:44:55\":{\"created\":true,\"attached\":true,\"ready\":true,\"mode\":\"direct\"},\"wired/02:11:22:33:44:66\":{\"created\":true,\"attached\":true,\"ready\":false,\"mode\":\"vpn\"}}}",-1,NULL));
    g_autoptr(GHashTable) applied=netns_applied_modes(parser);
    g_assert_cmpuint(netns_pending_count(desired,applied),==,1);
    JsonObject *ds=json_object_get_object_member(json_node_get_object(json_parser_get_root(parser)),"devices");
    JsonObject *wired=json_object_get_object_member(ds,"wired/02:11:22:33:44:66");
    json_object_set_boolean_member(wired,"ready",TRUE);
    g_autoptr(GHashTable) ready=netns_applied_modes(parser);
    g_assert_cmpuint(netns_pending_count(desired,ready),==,0);
    json_object_set_string_member(wired,"mode","direct");
    g_autoptr(GHashTable) mismatch=netns_applied_modes(parser);
    g_assert_cmpuint(netns_pending_count(desired,mismatch),==,1);
    json_object_set_string_member(wired,"error","repair failed");
    g_autoptr(GHashTable) failed=netns_applied_modes(parser);
    g_assert_false(g_hash_table_contains(failed,"wired/02:11:22:33:44:66"));
}
int main(int argc,char **argv) {
    g_test_init(&argc,&argv,NULL); curl_global_init(CURL_GLOBAL_DEFAULT);
    g_test_add_func("/evidence/pending-modes",pending_modes);
    g_test_add_func("/settings/service-status",service_status);
    g_test_add_func("/evidence/concurrent-reset",concurrent_reset);
    g_test_add_func("/evidence/display",display_evidence);
    g_test_add_func("/evidence/responses",responses);
    g_test_add_func("/evidence/dns",dns_response);
    g_test_add_func("/evidence/public-addresses",public_addresses);
    g_test_add_func("/evidence/no-interface",nonexistent_interface);
    g_test_add_func("/evidence/kernel-observer",kernel_observer);
    int result=g_test_run(); curl_global_cleanup(); return result;
}
