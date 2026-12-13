/* PC Guard — нативный монитор ПК и сервисов (Windows, Win32 API).
 * Один .exe, без браузера, без Python. Сборка: mingw-w64.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <ws2tcpip.h>
#include <netioapi.h>
#include <iphlpapi.h>
#include <winhttp.h>
#include <shlobj.h>
#include <commdlg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

#pragma comment(lib,"comctl32")
#pragma comment(lib,"psapi")
#pragma comment(lib,"iphlpapi")
#pragma comment(lib,"ws2_32")
#pragma comment(lib,"winhttp")
#pragma comment(lib,"comdlg32")
#pragma comment(lib,"shell32")
#pragma comment(lib,"ole32")

#define APP_NAME L"PC Guard"
#define MAX_SAMPLES 10800
#define MAX_PROCS 512
#define MAX_ADAPTERS 64
#define MAX_CHECKS 64
#define MAX_ALERTS 1000
#define CHART_POINTS 180

#define WM_APP_UPDATE (WM_APP+1)
#define WM_APP_CHECKDONE (WM_APP+2)

#define IDC_TAB 100
#define IDC_EXPORT 101
#define IDC_SNAPSHOT 102
#define IDC_PROC_LIST 110
#define IDC_PROC_REFRESH 111
#define IDC_PROC_KILL 112
#define IDC_NET_LIST 120
#define IDC_NET_REFRESH 121
#define IDC_CHECK_LIST 130
#define IDC_HTTP_EDIT 131
#define IDC_HTTP_ADD 132
#define IDC_TCP_EDIT 133
#define IDC_TCP_ADD 134
#define IDC_CHECK_DEL 135
#define IDC_CHECK_NOW 136
#define IDC_INTERVAL_EDIT 137
#define IDC_INTERVAL_SET 138
#define IDC_AUTOSTART 139
#define IDC_ALERT_LIST 140
#define IDC_ALERT_CLEAR 141
#define IDC_ALERT_EXPORT 142

typedef struct {
    SYSTEMTIME st;
    unsigned long long tick;
    double cpu, ram_pct, ram_used_mb, ram_total_mb;
    double disk_pct, disk_free_gb, disk_total_gb;
    double net_down, net_up;
    unsigned long long uptime;
    DWORD proc_count, tcp_count;
    int cpu_valid;
} Sample;

typedef struct {
    DWORD pid;
    wchar_t name[260];
    double cpu, mem_mb;
    unsigned long long prev_time, prev_stamp;
} ProcInfo;

typedef struct {
    DWORD index;
    wchar_t name[256];
    wchar_t ip[64];
    int up;
    unsigned long long in_oct, out_oct;
    unsigned long long prev_in, prev_out, prev_stamp;
    double down, up_bps;
    unsigned long long speed;
} AdapterInfo;

typedef struct {
    int type;              /* 0=HTTP, 1=TCP */
    wchar_t target[512];
    int ok, prev_ok;       /* -1 unknown */
    DWORD latency, code;
    wchar_t error[128];
    SYSTEMTIME last;
    unsigned long long last_tick;
} CheckItem;

typedef struct {
    SYSTEMTIME st;
    unsigned long long tick;
    wchar_t metric[32];
    wchar_t message[256];
    double value, baseline, z;
    int severity;          /* 0 info,1 warn,2 critical */
} Alert;

/* ---- globals ---- */
static HINSTANCE g_inst;
static HWND g_hwnd, g_tab;
static HWND g_btn_export, g_btn_snapshot;
static HWND g_proc_list, g_btn_proc_refresh, g_btn_proc_kill;
static HWND g_net_list, g_btn_net_refresh, g_lbl_net;
static HWND g_check_list, g_http_edit, g_http_add, g_tcp_edit, g_tcp_add;
static HWND g_check_del, g_check_now, g_interval_edit, g_interval_set, g_autostart;
static HWND g_alert_list, g_alert_clear, g_alert_export;
static int g_tab_index = 0;
static int g_dpi = 96;
static HFONT g_font_small, g_font_label, g_font_value, g_font_title;

static CRITICAL_SECTION g_cs, g_proc_cs, g_net_cs, g_check_cs, g_alert_cs;
static Sample g_samples[MAX_SAMPLES];
static int g_sample_count = 0, g_sample_head = -1;
static Sample g_latest;
static int g_have_latest = 0;
static ProcInfo g_procs[MAX_PROCS]; static int g_proc_count = 0;
static AdapterInfo g_adapters[MAX_ADAPTERS]; static int g_adapter_count = 0;
static CheckItem g_checks[MAX_CHECKS]; static int g_check_count = 0;
static Alert g_alerts[MAX_ALERTS]; static int g_alert_count = 0;
static unsigned long long g_alert_seen = 0;
static int g_check_interval = 15;
static wchar_t g_app_dir[MAX_PATH], g_ini_path[MAX_PATH], g_log_path[MAX_PATH];
static HANDLE g_stop_event, g_check_event, g_sampler_thread, g_check_thread;
static volatile int g_running = 1;
static int g_proc_sort_col = 3, g_proc_sort_desc = 1;
static unsigned long long g_tick = 0;
static int g_cpu_high = 0, g_ram_high = 0;
static unsigned long long g_last_alert_tick[8];
static wchar_t g_status[128];

/* colors */
#define COL_BG      RGB(241,245,249)
#define COL_HEADER  RGB(15,23,42)
#define COL_CARD    RGB(255,255,255)
#define COL_LINE    RGB(226,232,240)
#define COL_INK     RGB(15,23,42)
#define COL_MUTED   RGB(100,116,139)
#define COL_ACCENT  RGB(37,99,235)
#define COL_CPU     RGB(37,99,235)
#define COL_RAM     RGB(5,150,105)
#define COL_NET     RGB(217,119,6)
#define COL_OK      RGB(5,150,105)
#define COL_WARN    RGB(245,158,11)
#define COL_BAD     RGB(220,38,38)

#define S(x) MulDiv((x), g_dpi, 96)

static void log_line(const wchar_t *msg){
    FILE *f = _wfopen(g_log_path, L"a, ccs=UTF-8");
    if(!f) return;
    SYSTEMTIME st; GetLocalTime(&st);
    fwprintf(f, L"%04d-%02d-%02d %02d:%02d:%02d %s\n",
        st.wYear,st.wMonth,st.wDay,st.wHour,st.wMinute,st.wSecond,msg);
    fclose(f);
}
static void fmt_bytes(double b, wchar_t *out, int n){
    if(b < 1024) swprintf(out,n,L"%.0f Б/с",b);
    else if(b < 1048576) swprintf(out,n,L"%.1f КБ/с",b/1024);
    else swprintf(out,n,L"%.2f МБ/с",b/1048576);
}
static void fmt_gb(double gb, wchar_t *out, int n){ swprintf(out,n,L"%.0f ГБ",gb); }
static void fmt_uptime(unsigned long long s, wchar_t *out, int n){
    unsigned long long d=s/86400, h=(s%86400)/3600, m=(s%3600)/60;
    if(d) swprintf(out,n,L"%llu д %llu ч",d,h);
    else if(h) swprintf(out,n,L"%llu ч %llu м",h,m);
    else swprintf(out,n,L"%llu м",m);
}
static int cmp_double(const void*a,const void*b){
    double x=*(const double*)a,y=*(const double*)b; return (x>y)-(x<y);
}
static double median_of(double *v,int n){ if(n<=0)return 0; qsort(v,n,sizeof(double),cmp_double);
    return n%2? v[n/2] : (v[n/2-1]+v[n/2])/2.0; }
static Sample* sample_at(int i){ /* i=0 oldest */
    int start=(g_sample_head-g_sample_count+1+MAX_SAMPLES)%MAX_SAMPLES;
    return &g_samples[(start+i)%MAX_SAMPLES];
}

/* ================= метрики ================= */
static FILETIME s_prev_idle, s_prev_kernel, s_prev_user;
static int s_have_prev = 0;
static unsigned long long s_prev_net_in = 0, s_prev_net_out = 0, s_prev_net_stamp = 0;
static int s_have_net = 0;

static unsigned long long ft2ull(FILETIME ft){
    ULARGE_INTEGER u; u.LowPart=ft.dwLowDateTime; u.HighPart=ft.dwHighDateTime; return u.QuadPart;
}

static void collect_sample(Sample *out){
    memset(out,0,sizeof(*out));
    GetLocalTime(&out->st);
    out->tick = GetTickCount64();
    /* CPU */
    FILETIME idle,kernel,user;
    if(GetSystemTimes(&idle,&kernel,&user)){
        unsigned long long i=ft2ull(idle),k=ft2ull(kernel),u=ft2ull(user);
        if(s_have_prev){
            unsigned long long di=i-ft2ull(s_prev_idle);
            unsigned long long dt=(k-ft2ull(s_prev_kernel))+(u-ft2ull(s_prev_user));
            out->cpu = dt? 100.0*(1.0-(double)di/(double)dt) : 0.0;
            if(out->cpu<0)out->cpu=0;
            if(out->cpu>100)out->cpu=100;
            out->cpu_valid=1;
        }
        s_prev_idle=idle; s_prev_kernel=kernel; s_prev_user=user; s_have_prev=1;
    }
    /* RAM */
    MEMORYSTATUSEX ms; ms.dwLength=sizeof(ms);
    if(GlobalMemoryStatusEx(&ms)){
        double total=(double)ms.ullTotalPhys, avail=(double)ms.ullAvailPhys;
        out->ram_total_mb=total/1048576.0;
        out->ram_used_mb=(total-avail)/1048576.0;
        out->ram_pct= total? 100.0*(total-avail)/total : 0;
    }
    /* диски (фиксированные) */
    DWORD mask=GetLogicalDrives();
    unsigned long long tot=0, fre=0;
    for(int d=0;d<26;d++){
        if(!(mask&(1u<<d))) continue;
        wchar_t root[4]={ (wchar_t)('A'+d), ':', '\\', 0 };
        if(GetDriveTypeW(root)!=DRIVE_FIXED) continue;
        ULARGE_INTEGER freeb,totalb;
        if(GetDiskFreeSpaceExW(root,&freeb,&totalb,NULL)){ tot+=totalb.QuadPart; fre+=freeb.QuadPart; }
    }
    if(tot){ out->disk_total_gb=tot/1073741824.0; out->disk_free_gb=fre/1073741824.0;
             out->disk_pct=100.0*(tot-fre)/tot; }
    /* сеть */
    PMIB_IF_TABLE2 tbl=NULL;
    unsigned long long in=0,outb=0;
    if(GetIfTable2(&tbl)==NO_ERROR && tbl){
        for(ULONG i=0;i<tbl->NumEntries;i++){
            MIB_IF_ROW2 *r=&tbl->Table[i];
            if(r->Type==IF_TYPE_SOFTWARE_LOOPBACK) continue;
            if(!r->InterfaceAndOperStatusFlags.HardwareInterface) continue;
            in+=r->InOctets; outb+=r->OutOctets;
        }
        FreeMibTable(tbl);
    }
    unsigned long long stamp=GetTickCount64();
    if(s_have_net && stamp>s_prev_net_stamp){
        double dt=(stamp-s_prev_net_stamp)/1000.0;
        if(dt>0){
            out->net_down=(in>=s_prev_net_in)? (in-s_prev_net_in)/dt : 0;
            out->net_up=(outb>=s_prev_net_out)? (outb-s_prev_net_out)/dt : 0;
        }
    }
    s_prev_net_in=in; s_prev_net_out=outb; s_prev_net_stamp=stamp; s_have_net=1;
    out->uptime=GetTickCount64()/1000;
}

static DWORD count_tcp(void){
    DWORD n=0; PMIB_TCPTABLE2 t=NULL; ULONG sz=0;
    if(GetTcpTable2(NULL,&sz,FALSE)==ERROR_INSUFFICIENT_BUFFER && sz){
        t=(PMIB_TCPTABLE2)malloc(sz);
        if(t && GetTcpTable2(t,&sz,FALSE)==NO_ERROR)
            for(DWORD i=0;i<t->dwNumEntries;i++) if(t->table[i].dwState==MIB_TCP_STATE_ESTAB) n++;
        free(t);
    }
    return n;
}

static void collect_processes(void){
    ProcInfo fresh[MAX_PROCS]; int n=0;
    unsigned long long stamp=GetTickCount64();
    HANDLE snap=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    if(snap==INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe; pe.dwSize=sizeof(pe);
    if(Process32FirstW(snap,&pe)){
        do{
            if(pe.th32ProcessID==0) continue;
            if(n>=MAX_PROCS) break;
            ProcInfo *p=&fresh[n++];
            memset(p,0,sizeof(*p));
            p->pid=pe.th32ProcessID;
            wcsncpy(p->name,pe.szExeFile,259);
            HANDLE h=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,p->pid);
            if(h){
                FILETIME c,e,k,u;
                if(GetProcessTimes(h,&c,&e,&k,&u)) p->prev_time=ft2ull(k)+ft2ull(u);
                PROCESS_MEMORY_COUNTERS_EX mc; mc.cb=sizeof(mc);
                if(GetProcessMemoryInfo(h,(PROCESS_MEMORY_COUNTERS*)&mc,sizeof(mc)))
                    p->mem_mb=(double)mc.WorkingSetSize/1048576.0;
                CloseHandle(h);
            }
            p->prev_stamp=stamp;
        }while(Process32NextW(snap,&pe));
    }
    CloseHandle(snap);
    /* CPU% по разнице времён */
    EnterCriticalSection(&g_proc_cs);
    SYSTEM_INFO si; GetSystemInfo(&si);
    double ncpu=si.dwNumberOfProcessors? si.dwNumberOfProcessors:1;
    for(int i=0;i<n;i++){
        ProcInfo *p=&fresh[i];
        for(int j=0;j<g_proc_count;j++){
            if(g_procs[j].pid==p->pid && g_procs[j].prev_stamp<p->prev_stamp){
                unsigned long long dt=(p->prev_stamp-g_procs[j].prev_stamp)*10000ULL; /* 100нс */
                if(dt>0 && p->prev_time>=g_procs[j].prev_time){
                    double d=(double)(p->prev_time-g_procs[j].prev_time);
                    p->cpu=100.0*d/(dt*ncpu);
                    if(p->cpu>100)p->cpu=100; if(p->cpu<0)p->cpu=0;
                }
                break;
            }
        }
    }
    memcpy(g_procs,fresh,n*sizeof(ProcInfo));
    g_proc_count=n;
    LeaveCriticalSection(&g_proc_cs);
}

static void collect_network(void){
    AdapterInfo fresh[MAX_ADAPTERS]; int n=0;
    unsigned long long stamp=GetTickCount64();
    PMIB_IF_TABLE2 tbl=NULL;
    if(GetIfTable2(&tbl)!=NO_ERROR || !tbl) return;
    /* IP-адреса */
    IP_ADAPTER_ADDRESSES *aa=NULL; ULONG aasz=0;
    GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST|GAA_FLAG_SKIP_MULTICAST|GAA_FLAG_SKIP_DNS_SERVER, NULL, NULL, &aasz);
    if(aasz){ aa=(IP_ADAPTER_ADDRESSES*)malloc(aasz);
        if(GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST|GAA_FLAG_SKIP_MULTICAST|GAA_FLAG_SKIP_DNS_SERVER, NULL, aa, &aasz)!=NO_ERROR){ free(aa); aa=NULL; } }
    for(ULONG i=0;i<tbl->NumEntries && n<MAX_ADAPTERS;i++){
        MIB_IF_ROW2 *r=&tbl->Table[i];
        if(r->Type==IF_TYPE_SOFTWARE_LOOPBACK) continue;
        if(!r->InterfaceAndOperStatusFlags.HardwareInterface) continue;
        AdapterInfo *a=&fresh[n++];
        memset(a,0,sizeof(*a));
        a->index=r->InterfaceIndex;
        wcsncpy(a->name,r->Alias,255);
        a->up=(r->OperStatus==IfOperStatusUp);
        a->in_oct=r->InOctets; a->out_oct=r->OutOctets;
        a->speed=r->ReceiveLinkSpeed;
        a->prev_stamp=stamp;
        if(aa){
            for(IP_ADAPTER_ADDRESSES *p=aa;p;p=p->Next){
                if(p->IfIndex==r->InterfaceIndex && p->FirstUnicastAddress){
                    SOCKADDR_IN *sa=(SOCKADDR_IN*)p->FirstUnicastAddress->Address.lpSockaddr;
                    if(sa && sa->sin_family==AF_INET){
                        unsigned char *b=(unsigned char*)&sa->sin_addr;
                        swprintf(a->ip,64,L"%u.%u.%u.%u",b[0],b[1],b[2],b[3]);
                    }
                    break;
                }
            }
        }
    }
    FreeMibTable(tbl); if(aa) free(aa);
    EnterCriticalSection(&g_net_cs);
    for(int i=0;i<n;i++){
        AdapterInfo *a=&fresh[i];
        for(int j=0;j<g_adapter_count;j++){
            if(g_adapters[j].index==a->index && g_adapters[j].prev_stamp<a->prev_stamp){
                double dt=(a->prev_stamp-g_adapters[j].prev_stamp)/1000.0;
                if(dt>0){
                    a->down=(a->in_oct>=g_adapters[j].in_oct)? (a->in_oct-g_adapters[j].in_oct)/dt:0;
                    a->up_bps=(a->out_oct>=g_adapters[j].out_oct)? (a->out_oct-g_adapters[j].out_oct)/dt:0;
                }
                break;
            }
        }
    }
    memcpy(g_adapters,fresh,n*sizeof(AdapterInfo));
    g_adapter_count=n;
    LeaveCriticalSection(&g_net_cs);
}

/* ================= события / аномалии ================= */
static void add_alert(const wchar_t *metric,const wchar_t *msg,double value,double baseline,double z,int severity){
    EnterCriticalSection(&g_alert_cs);
    if(g_alert_count>=MAX_ALERTS){
        memmove(g_alerts,g_alerts+1,(MAX_ALERTS-1)*sizeof(Alert));
        g_alert_count=MAX_ALERTS-1;
    }
    Alert *a=&g_alerts[g_alert_count++];
    memset(a,0,sizeof(*a));
    GetLocalTime(&a->st); a->tick=GetTickCount64();
    wcsncpy(a->metric,metric,31); wcsncpy(a->message,msg,255);
    a->value=value; a->baseline=baseline; a->z=z; a->severity=severity;
    LeaveCriticalSection(&g_alert_cs);
    wchar_t line[400]; swprintf(line,400,L"[%s] %s",metric,msg); log_line(line);
}
static int alert_allowed(int slot,unsigned long long now,unsigned long long gap_ms){
    if(now-g_last_alert_tick[slot]<gap_ms) return 0;
    g_last_alert_tick[slot]=now; return 1;
}
static void metric_baseline(const wchar_t *which,double *med,double *mad,int *n){
    int take=g_sample_count-1; if(take>300)take=300; if(take<60){*n=0;return;}
    double v[300];
    for(int i=0;i<take;i++){
        Sample *s=sample_at(g_sample_count-1-take+i);
        if(wcscmp(which,L"cpu")==0) v[i]=s->cpu;
        else if(wcscmp(which,L"ram")==0) v[i]=s->ram_pct;
        else if(wcscmp(which,L"net")==0) v[i]=s->net_down+s->net_up;
        else v[i]=0;
    }
    *n=take;
    double m=median_of(v,take);
    double dev[300]; for(int i=0;i<take;i++)dev[i]=fabs(v[i]-m);
    double md=median_of(dev,take);
    *med=m; *mad=md;
}
static void detect_anomalies(const Sample *cur){
    unsigned long long now=cur->tick;
    if(g_sample_count>=60){
        double med,mad; int n; wchar_t msg[256];
        metric_baseline(L"cpu",&med,&mad,&n);
        if(n && mad>0.5 && cur->cpu>=50){
            double z=0.6745*(cur->cpu-med)/mad;
            if(z>=8 && alert_allowed(0,now,120000)){
                swprintf(msg,256,L"CPU: резкий рост до %.0f%% (обычно %.0f%%)",cur->cpu,med);
                add_alert(L"CPU",msg,cur->cpu,med,z,1);
            }
        }
        metric_baseline(L"ram",&med,&mad,&n);
        if(n && mad>0.5 && cur->ram_pct>=70){
            double z=0.6745*(cur->ram_pct-med)/mad;
            if(z>=8 && alert_allowed(1,now,120000)){
                swprintf(msg,256,L"Память: резкий рост до %.0f%% (обычно %.0f%%)",cur->ram_pct,med);
                add_alert(L"RAM",msg,cur->ram_pct,med,z,1);
            }
        }
        metric_baseline(L"net",&med,&mad,&n);
        double net=cur->net_down+cur->net_up;
        if(n && mad>1024 && net>1048576){
            double z=0.6745*(net-med)/mad;
            if(z>=10 && alert_allowed(2,now,120000)){
                wchar_t b[64]; fmt_bytes(net,b,64);
                swprintf(msg,256,L"Сеть: всплеск трафика %s",b);
                add_alert(L"Сеть",msg,net,med,z,0);
            }
        }
    }
    /* пороговые правила */
    if(cur->cpu_valid && cur->cpu>=97){ g_cpu_high++; } else g_cpu_high=0;
    if(g_cpu_high>=30 && alert_allowed(3,now,300000)){
        wchar_t msg[256]; swprintf(msg,256,L"CPU загружен ≥97%% уже %d с",g_cpu_high);
        add_alert(L"CPU",msg,cur->cpu,97,0,2);
    }
    if(cur->ram_pct>=95){ g_ram_high++; } else g_ram_high=0;
    if(g_ram_high>=30 && alert_allowed(4,now,300000)){
        wchar_t msg[256]; swprintf(msg,256,L"Свободной памяти <5%% уже %d с",g_ram_high);
        add_alert(L"RAM",msg,cur->ram_pct,95,0,2);
    }
    if(cur->disk_total_gb>0 && cur->disk_pct>=95 && alert_allowed(5,now,3600000)){
        wchar_t msg[256]; swprintf(msg,256,L"Диск заполнен на %.0f%% (свободно %.0f ГБ)",cur->disk_pct,cur->disk_free_gb);
        add_alert(L"Диск",msg,cur->disk_pct,95,0,2);
    }
}

/* ================= проверки сервисов ================= */
static int http_check(const wchar_t *url,DWORD *latency,DWORD *code,wchar_t *err,int errn){
    *latency=0;*code=0;err[0]=0;
    wchar_t full[600];
    if(wcsncmp(url,L"http://",7)!=0 && wcsncmp(url,L"https://",8)!=0)
        swprintf(full,600,L"https://%s",url);
    else wcsncpy(full,url,599);
    URL_COMPONENTS uc; memset(&uc,0,sizeof(uc));
    uc.dwStructSize=sizeof(uc);
    wchar_t host[256]={0},path[512]={0};
    uc.lpszHostName=host; uc.dwHostNameLength=255;
    uc.lpszUrlPath=path; uc.dwUrlPathLength=511;
    uc.dwSchemeLength=(DWORD)-1; uc.dwExtraInfoLength=(DWORD)-1;
    if(!WinHttpCrackUrl(full,(DWORD)wcslen(full),0,&uc)){ swprintf(err,errn,L"неверный URL"); return 0; }
    if(!uc.dwUrlPathLength) wcscpy(path,L"/");
    HINTERNET ses=WinHttpOpen(L"PCGuard/1.0",WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);
    if(!ses){ swprintf(err,errn,L"WinHTTP не открылся"); return 0; }
    WinHttpSetTimeouts(ses,5000,5000,5000,5000);
    unsigned long long t0=GetTickCount64();
    int ok=0;
    HINTERNET con=WinHttpConnect(ses,host,uc.nPort,0);
    if(con){
        DWORD flags=(uc.nScheme==INTERNET_SCHEME_HTTPS)?WINHTTP_FLAG_SECURE:0;
        HINTERNET req=WinHttpOpenRequest(con,L"GET",path,NULL,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,flags);
        if(req){
            if(WinHttpSendRequest(req,WINHTTP_NO_ADDITIONAL_HEADERS,0,WINHTTP_NO_REQUEST_DATA,0,0,0)
               && WinHttpReceiveResponse(req,NULL)){
                DWORD st=0,sz=sizeof(st),idx=0;
                if(WinHttpQueryHeaders(req,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,WINHTTP_HEADER_NAME_BY_INDEX,&st,&sz,&idx)){
                    *code=st; ok=(st>=200&&st<400);
                    if(!ok) swprintf(err,errn,L"HTTP %lu",(unsigned long)st);
                }
            } else swprintf(err,errn,L"ошибка %lu",(unsigned long)GetLastError());
            WinHttpCloseHandle(req);
        }
        WinHttpCloseHandle(con);
    } else swprintf(err,errn,L"нет соединения");
    WinHttpCloseHandle(ses);
    *latency=(DWORD)(GetTickCount64()-t0);
    return ok;
}
static int tcp_check(const wchar_t *target,DWORD *latency,wchar_t *err,int errn){
    *latency=0;err[0]=0;
    wchar_t host[256]={0}; int port=0;
    const wchar_t *colon=wcsrchr(target,L':');
    if(!colon){ swprintf(err,errn,L"нужен host:port"); return 0; }
    int hl=(int)(colon-target); if(hl<=0||hl>255){swprintf(err,errn,L"неверный адрес");return 0;}
    wcsncpy(host,target,hl); host[hl]=0;
    port=_wtoi(colon+1); if(port<=0||port>65535){swprintf(err,errn,L"неверный порт");return 0;}
    char hostA[256],portA[16];
    WideCharToMultiByte(CP_ACP,0,host,-1,hostA,256,NULL,NULL);
    sprintf(portA,"%d",port);
    struct addrinfo hints,*res=NULL; memset(&hints,0,sizeof(hints));
    hints.ai_family=AF_UNSPEC; hints.ai_socktype=SOCK_STREAM;
    unsigned long long t0=GetTickCount64();
    if(getaddrinfo(hostA,portA,&hints,&res)!=0||!res){ swprintf(err,errn,L"DNS не разрешён"); return 0; }
    SOCKET s=socket(res->ai_family,res->ai_socktype,res->ai_protocol);
    int ok=0;
    if(s!=INVALID_SOCKET){
        u_long nb=1; ioctlsocket(s,FIONBIO,&nb);
        int rc=connect(s,res->ai_addr,(int)res->ai_addrlen);
        if(rc==0) ok=1;
        else if(WSAGetLastError()==WSAEWOULDBLOCK){
            fd_set wset; FD_ZERO(&wset); FD_SET(s,&wset);
            struct timeval tv={3,0};
            if(select(0,NULL,&wset,NULL,&tv)>0){
                int soerr=0; int len=sizeof(soerr);
                getsockopt(s,SOL_SOCKET,SO_ERROR,(char*)&soerr,&len);
                ok=(soerr==0);
            } else swprintf(err,errn,L"таймаут");
        } else swprintf(err,errn,L"connect %d",WSAGetLastError());
        closesocket(s);
    }
    freeaddrinfo(res);
    *latency=(DWORD)(GetTickCount64()-t0);
    return ok;
}

static void load_checks(void){
    g_check_count=0;
    int nh=GetPrivateProfileIntW(L"HTTP",L"count",0,g_ini_path);
    int nt=GetPrivateProfileIntW(L"TCP",L"count",0,g_ini_path);
    wchar_t key[16],val[512];
    for(int i=0;i<nh && g_check_count<MAX_CHECKS;i++){
        swprintf(key,16,L"%d",i);
        GetPrivateProfileStringW(L"HTTP",key,L"",val,512,g_ini_path);
        if(val[0]){ CheckItem*c=&g_checks[g_check_count++]; memset(c,0,sizeof(*c));
            c->type=0; wcsncpy(c->target,val,511); c->ok=-1; c->prev_ok=-1; }
    }
    for(int i=0;i<nt && g_check_count<MAX_CHECKS;i++){
        swprintf(key,16,L"%d",i);
        GetPrivateProfileStringW(L"TCP",key,L"",val,512,g_ini_path);
        if(val[0]){ CheckItem*c=&g_checks[g_check_count++]; memset(c,0,sizeof(*c));
            c->type=1; wcsncpy(c->target,val,511); c->ok=-1; c->prev_ok=-1; }
    }
    g_check_interval=GetPrivateProfileIntW(L"Settings",L"interval",15,g_ini_path);
    if(g_check_interval<5)g_check_interval=5; if(g_check_interval>300)g_check_interval=300;
}
static void save_checks(void){
    wchar_t num[16],key[16];
    /* удалить старые ключи */
    int oh=GetPrivateProfileIntW(L"HTTP",L"count",0,g_ini_path);
    int ot=GetPrivateProfileIntW(L"TCP",L"count",0,g_ini_path);
    for(int i=0;i<oh;i++){swprintf(key,16,L"%d",i);WritePrivateProfileStringW(L"HTTP",key,NULL,g_ini_path);}
    for(int i=0;i<ot;i++){swprintf(key,16,L"%d",i);WritePrivateProfileStringW(L"TCP",key,NULL,g_ini_path);}
    int nh=0,nt=0;
    for(int i=0;i<g_check_count;i++){
        CheckItem*c=&g_checks[i];
        if(c->type==0){ swprintf(key,16,L"%d",nh++); WritePrivateProfileStringW(L"HTTP",key,c->target,g_ini_path); }
        else { swprintf(key,16,L"%d",nt++); WritePrivateProfileStringW(L"TCP",key,c->target,g_ini_path); }
    }
    swprintf(num,16,L"%d",nh); WritePrivateProfileStringW(L"HTTP",L"count",num,g_ini_path);
    swprintf(num,16,L"%d",nt); WritePrivateProfileStringW(L"TCP",L"count",num,g_ini_path);
    swprintf(num,16,L"%d",g_check_interval); WritePrivateProfileStringW(L"Settings",L"interval",num,g_ini_path);
}
static void ensure_default_checks(void){
    if(GetFileAttributesW(g_ini_path)!=INVALID_FILE_ATTRIBUTES) return;
    g_check_count=0;
    const wchar_t *https[]={L"https://api.github.com",L"https://ya.ru"};
    const wchar_t *tcps[]={L"1.1.1.1:443",L"8.8.8.8:53"};
    for(int i=0;i<2;i++){ CheckItem*c=&g_checks[g_check_count++]; memset(c,0,sizeof(*c)); c->type=0; wcsncpy(c->target,https[i],511); c->ok=-1;c->prev_ok=-1; }
    for(int i=0;i<2;i++){ CheckItem*c=&g_checks[g_check_count++]; memset(c,0,sizeof(*c)); c->type=1; wcsncpy(c->target,tcps[i],511); c->ok=-1;c->prev_ok=-1; }
    save_checks();
}

/* ================= потоки ================= */
static DWORD WINAPI sampler_thread(LPVOID arg){
    (void)arg;
    while(g_running){
        Sample s; collect_sample(&s);
        if(g_tick%2==0){ collect_processes(); collect_network(); s.tcp_count=count_tcp(); }
        EnterCriticalSection(&g_cs);
        g_sample_head=(g_sample_head+1)%MAX_SAMPLES;
        g_samples[g_sample_head]=s;
        if(g_sample_count<MAX_SAMPLES) g_sample_count++;
        g_latest=s; g_have_latest=1;
        LeaveCriticalSection(&g_cs);
        EnterCriticalSection(&g_proc_cs); s.proc_count=g_proc_count; LeaveCriticalSection(&g_proc_cs);
        detect_anomalies(&s);
        g_tick++;
        PostMessage(g_hwnd,WM_APP_UPDATE,0,0);
        if(WaitForSingleObject(g_stop_event,1000)==WAIT_OBJECT_0) break;
    }
    return 0;
}
static DWORD WINAPI check_thread(LPVOID arg){
    (void)arg;
    while(g_running){
        CheckItem local[MAX_CHECKS]; int n;
        EnterCriticalSection(&g_check_cs); n=g_check_count; memcpy(local,g_checks,n*sizeof(CheckItem)); LeaveCriticalSection(&g_check_cs);
        for(int i=0;i<n && g_running;i++){
            DWORD lat=0,code=0; wchar_t err[128]; int ok;
            if(local[i].type==0) ok=http_check(local[i].target,&lat,&code,err,128);
            else ok=tcp_check(local[i].target,&lat,err,128);
            EnterCriticalSection(&g_check_cs);
            for(int j=0;j<g_check_count;j++){
                if(g_checks[j].type==local[i].type && wcscmp(g_checks[j].target,local[i].target)==0){
                    CheckItem*c=&g_checks[j];
                    c->prev_ok=c->ok; c->ok=ok; c->latency=lat; c->code=code;
                    wcsncpy(c->error,err,127); GetLocalTime(&c->last); c->last_tick=GetTickCount64();
                    if(c->prev_ok==1 && ok==0){ wchar_t m[600]; swprintf(m,600,L"Сервис недоступен: %s",c->target); add_alert(L"Сервис",m,0,0,0,2); }
                    else if(c->prev_ok==0 && ok==1){ wchar_t m[600]; swprintf(m,600,L"Сервис восстановлен: %s",c->target); add_alert(L"Сервис",m,0,0,0,0); }
                    break;
                }
            }
            LeaveCriticalSection(&g_check_cs);
        }
        PostMessage(g_hwnd,WM_APP_CHECKDONE,0,0);
        WaitForSingleObject(g_check_event,(DWORD)g_check_interval*1000);
        if(WaitForSingleObject(g_stop_event,0)==WAIT_OBJECT_0) break;
    }
    return 0;
}

/* ================= UI: создание ================= */
static HWND mk_button(HWND parent,const wchar_t *text,int id,int x,int y,int w,int h){
    HWND b=CreateWindowExW(0,L"BUTTON",text,WS_CHILD|BS_PUSHBUTTON|WS_TABSTOP,
        x,y,w,h,parent,(HMENU)(INT_PTR)id,g_inst,NULL);
    SendMessage(b,WM_SETFONT,(WPARAM)g_font_label,TRUE);
    return b;
}
static HWND mk_edit(HWND parent,int id,int x,int y,int w,int h,const wchar_t *cue){
    HWND e=CreateWindowExW(WS_EX_CLIENTEDGE,L"EDIT",L"",WS_CHILD|WS_TABSTOP|ES_AUTOHSCROLL,
        x,y,w,h,parent,(HMENU)(INT_PTR)id,g_inst,NULL);
    SendMessage(e,WM_SETFONT,(WPARAM)g_font_label,TRUE);
    if(cue && cue[0]) SendMessage(e,EM_SETCUEBANNER,0,(LPARAM)cue);
    return e;
}
static HWND mk_list(HWND parent,int id,int x,int y,int w,int h){
    HWND l=CreateWindowExW(WS_EX_CLIENTEDGE,WC_LISTVIEWW,L"",WS_CHILD|LVS_REPORT|LVS_SINGLESEL|LVS_SHOWSELALWAYS,
        x,y,w,h,parent,(HMENU)(INT_PTR)id,g_inst,NULL);
    ListView_SetExtendedListViewStyle(l,LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER);
    SendMessage(l,WM_SETFONT,(WPARAM)g_font_label,TRUE);
    return l;
}
static void add_col(HWND l,int i,const wchar_t *t,int w,int fmt){
    LVCOLUMNW c; memset(&c,0,sizeof(c)); c.mask=LVCF_TEXT|LVCF_WIDTH|LVCF_FMT;
    c.pszText=(LPWSTR)t; c.cx=w; c.fmt=fmt; ListView_InsertColumn(l,i,&c);
}
static void create_controls(HWND hwnd){
    g_btn_export=mk_button(hwnd,L"Экспорт CSV",IDC_EXPORT,0,0,S(110),S(34));
    g_btn_snapshot=mk_button(hwnd,L"Снимок",IDC_SNAPSHOT,0,0,S(90),S(34));
    INITCOMMONCONTROLSEX ic={sizeof(ic),ICC_TAB_CLASSES|ICC_LISTVIEW_CLASSES};
    InitCommonControlsEx(&ic);
    g_tab=CreateWindowExW(0,WC_TABCONTROLW,L"",WS_CHILD|WS_VISIBLE|WS_CLIPSIBLINGS,
        S(16),S(82),S(400),S(30),hwnd,(HMENU)IDC_TAB,g_inst,NULL);
    SendMessage(g_tab,WM_SETFONT,(WPARAM)g_font_label,TRUE);
    const wchar_t *tabs[]={L"Обзор",L"Процессы",L"Сеть",L"Проверки",L"Аномалии"};
    for(int i=0;i<5;i++){ TCITEMW it; memset(&it,0,sizeof(it)); it.mask=TCIF_TEXT; it.pszText=(LPWSTR)tabs[i];
        SendMessage(g_tab,TCM_INSERTITEMW,i,(LPARAM)&it); }
    /* процессы */
    g_proc_list=mk_list(hwnd,IDC_PROC_LIST,0,0,100,100);
    add_col(g_proc_list,0,L"Процесс",S(300),LVCFMT_LEFT);
    add_col(g_proc_list,1,L"PID",S(70),LVCFMT_RIGHT);
    add_col(g_proc_list,2,L"CPU, %",S(80),LVCFMT_RIGHT);
    add_col(g_proc_list,3,L"Память, МБ",S(110),LVCFMT_RIGHT);
    g_btn_proc_refresh=mk_button(hwnd,L"Обновить",IDC_PROC_REFRESH,0,0,S(110),S(32));
    g_btn_proc_kill=mk_button(hwnd,L"Завершить процесс",IDC_PROC_KILL,0,0,S(170),S(32));
    /* сеть */
    g_net_list=mk_list(hwnd,IDC_NET_LIST,0,0,100,100);
    add_col(g_net_list,0,L"Адаптер",S(220),LVCFMT_LEFT);
    add_col(g_net_list,1,L"IP",S(130),LVCFMT_LEFT);
    add_col(g_net_list,2,L"Статус",S(90),LVCFMT_LEFT);
    add_col(g_net_list,3,L"Вниз",S(100),LVCFMT_RIGHT);
    add_col(g_net_list,4,L"Вверх",S(100),LVCFMT_RIGHT);
    add_col(g_net_list,5,L"Принято",S(110),LVCFMT_RIGHT);
    add_col(g_net_list,6,L"Отправлено",S(110),LVCFMT_RIGHT);
    g_btn_net_refresh=mk_button(hwnd,L"Обновить",IDC_NET_REFRESH,0,0,S(110),S(32));
    g_lbl_net=CreateWindowExW(0,L"STATIC",L"",WS_CHILD|SS_LEFT,0,0,100,S(24),hwnd,NULL,g_inst,NULL);
    SendMessage(g_lbl_net,WM_SETFONT,(WPARAM)g_font_label,TRUE);
    /* проверки */
    g_check_list=mk_list(hwnd,IDC_CHECK_LIST,0,0,100,100);
    add_col(g_check_list,0,L"Тип",S(70),LVCFMT_LEFT);
    add_col(g_check_list,1,L"Адрес",S(320),LVCFMT_LEFT);
    add_col(g_check_list,2,L"Статус",S(90),LVCFMT_LEFT);
    add_col(g_check_list,3,L"Задержка",S(90),LVCFMT_RIGHT);
    add_col(g_check_list,4,L"Код",S(60),LVCFMT_RIGHT);
    add_col(g_check_list,5,L"Проверено",S(110),LVCFMT_LEFT);
    g_http_edit=mk_edit(hwnd,IDC_HTTP_EDIT,0,0,S(380),S(28),L"https://example.com/health");
    g_http_add=mk_button(hwnd,L"+ HTTP",IDC_HTTP_ADD,0,0,S(90),S(30));
    g_tcp_edit=mk_edit(hwnd,IDC_TCP_EDIT,0,0,S(240),S(28),L"host:port");
    g_tcp_add=mk_button(hwnd,L"+ TCP",IDC_TCP_ADD,0,0,S(90),S(30));
    g_check_del=mk_button(hwnd,L"Удалить",IDC_CHECK_DEL,0,0,S(100),S(30));
    g_check_now=mk_button(hwnd,L"Проверить сейчас",IDC_CHECK_NOW,0,0,S(150),S(30));
    g_interval_edit=mk_edit(hwnd,IDC_INTERVAL_EDIT,0,0,S(60),S(28),L"");
    g_interval_set=mk_button(hwnd,L"Интервал, с",IDC_INTERVAL_SET,0,0,S(110),S(30));
    g_autostart=mk_button(hwnd,L"Автозапуск: выкл",IDC_AUTOSTART,0,0,S(160),S(30));
    /* аномалии */
    g_alert_list=mk_list(hwnd,IDC_ALERT_LIST,0,0,100,100);
    add_col(g_alert_list,0,L"Время",S(90),LVCFMT_LEFT);
    add_col(g_alert_list,1,L"Метрика",S(80),LVCFMT_LEFT);
    add_col(g_alert_list,2,L"Значение",S(90),LVCFMT_RIGHT);
    add_col(g_alert_list,3,L"Базлайн",S(90),LVCFMT_RIGHT);
    add_col(g_alert_list,4,L"Отклон.",S(80),LVCFMT_RIGHT);
    add_col(g_alert_list,5,L"Сообщение",S(420),LVCFMT_LEFT);
    g_alert_clear=mk_button(hwnd,L"Очистить",IDC_ALERT_CLEAR,0,0,S(110),S(32));
    g_alert_export=mk_button(hwnd,L"Экспорт событий",IDC_ALERT_EXPORT,0,0,S(150),S(32));
}
static void show_tab(int idx){
    g_tab_index=idx;
    int proc=(idx==1),net=(idx==2),chk=(idx==3),alr=(idx==4);
    ShowWindow(g_proc_list,proc?SW_SHOW:SW_HIDE);
    ShowWindow(g_btn_proc_refresh,proc?SW_SHOW:SW_HIDE);
    ShowWindow(g_btn_proc_kill,proc?SW_SHOW:SW_HIDE);
    ShowWindow(g_net_list,net?SW_SHOW:SW_HIDE);
    ShowWindow(g_btn_net_refresh,net?SW_SHOW:SW_HIDE);
    ShowWindow(g_lbl_net,net?SW_SHOW:SW_HIDE);
    ShowWindow(g_check_list,chk?SW_SHOW:SW_HIDE);
    ShowWindow(g_http_edit,chk?SW_SHOW:SW_HIDE); ShowWindow(g_http_add,chk?SW_SHOW:SW_HIDE);
    ShowWindow(g_tcp_edit,chk?SW_SHOW:SW_HIDE); ShowWindow(g_tcp_add,chk?SW_SHOW:SW_HIDE);
    ShowWindow(g_check_del,chk?SW_SHOW:SW_HIDE); ShowWindow(g_check_now,chk?SW_SHOW:SW_HIDE);
    ShowWindow(g_interval_edit,chk?SW_SHOW:SW_HIDE); ShowWindow(g_interval_set,chk?SW_SHOW:SW_HIDE);
    ShowWindow(g_autostart,chk?SW_SHOW:SW_HIDE);
    ShowWindow(g_alert_list,alr?SW_SHOW:SW_HIDE);
    ShowWindow(g_alert_clear,alr?SW_SHOW:SW_HIDE); ShowWindow(g_alert_export,alr?SW_SHOW:SW_HIDE);
    InvalidateRect(g_hwnd,NULL,FALSE);
}
static void layout(HWND hwnd){
    RECT r; GetClientRect(hwnd,&r); int cw=r.right,ch=r.bottom;
    MoveWindow(g_btn_export,cw-S(220),S(22),S(110),S(34),TRUE);
    MoveWindow(g_btn_snapshot,cw-S(100),S(22),S(90),S(34),TRUE);
    MoveWindow(g_tab,S(16),S(82),cw-S(32),S(30),TRUE);
    int top=S(124), pad=S(16), bw=cw-2*pad;
    int bottom=ch-S(56);
    /* процессы */
    MoveWindow(g_proc_list,pad,top,bw,bottom-top,TRUE);
    MoveWindow(g_btn_proc_refresh,pad,ch-S(44),S(110),S(32),TRUE);
    MoveWindow(g_btn_proc_kill,pad+S(120),ch-S(44),S(170),S(32),TRUE);
    /* сеть */
    MoveWindow(g_net_list,pad,top,bw,S(240),TRUE);
    MoveWindow(g_lbl_net,pad,top+S(250),bw,S(24),TRUE);
    MoveWindow(g_btn_net_refresh,pad,ch-S(44),S(110),S(32),TRUE);
    /* проверки */
    MoveWindow(g_check_list,pad,top,bw,S(240),TRUE);
    int y=top+S(250);
    MoveWindow(g_http_edit,pad,y,S(380),S(28),TRUE);
    MoveWindow(g_http_add,pad+S(390),y-S(1),S(90),S(30),TRUE);
    MoveWindow(g_tcp_edit,pad+S(490),y,S(240),S(28),TRUE);
    MoveWindow(g_tcp_add,pad+S(740),y-S(1),S(90),S(30),TRUE);
    int y2=y+S(40);
    MoveWindow(g_check_del,pad,y2,S(100),S(30),TRUE);
    MoveWindow(g_check_now,pad+S(110),y2,S(150),S(30),TRUE);
    MoveWindow(g_interval_edit,pad+S(280),y2,S(60),S(28),TRUE);
    MoveWindow(g_interval_set,pad+S(350),y2-S(1),S(110),S(30),TRUE);
    MoveWindow(g_autostart,pad+S(480),y2-S(1),S(160),S(30),TRUE);
    /* аномалии */
    MoveWindow(g_alert_list,pad,top,bw,bottom-top,TRUE);
    MoveWindow(g_alert_clear,pad,ch-S(44),S(110),S(32),TRUE);
    MoveWindow(g_alert_export,pad+S(120),ch-S(44),S(150),S(32),TRUE);
}

/* ================= отрисовка ================= */
static void fill_rect(HDC dc,RECT r,COLORREF c){ HBRUSH b=CreateSolidBrush(c); FillRect(dc,&r,b); DeleteObject(b); }
static void draw_text(HDC dc,const wchar_t *t,RECT r,COLORREF c,HFONT f,UINT fmt){
    HFONT old=(HFONT)SelectObject(dc,f); SetTextColor(dc,c); SetBkMode(dc,TRANSPARENT);
    DrawTextW(dc,t,-1,&r,fmt); SelectObject(dc,old);
}
static void card(HDC dc,RECT r){
    HBRUSH b=CreateSolidBrush(COL_CARD); HPEN p=CreatePen(PS_SOLID,1,COL_LINE);
    HBRUSH ob=SelectObject(dc,b); HPEN op=SelectObject(dc,p);
    RoundRect(dc,r.left,r.top,r.right,r.bottom,S(14),S(14));
    SelectObject(dc,ob); SelectObject(dc,op); DeleteObject(b); DeleteObject(p);
}
static void kpi(HDC dc,RECT r,const wchar_t *label,const wchar_t *value,const wchar_t *sub,COLORREF vc){
    card(dc,r);
    RECT lr={r.left+S(14),r.top+S(10),r.right-S(10),r.top+S(28)};
    draw_text(dc,label,lr,COL_MUTED,g_font_small,DT_LEFT|DT_SINGLELINE|DT_VCENTER);
    RECT vr={r.left+S(14),r.top+S(28),r.right-S(10),r.top+S(58)};
    draw_text(dc,value,vr,vc,g_font_value,DT_LEFT|DT_SINGLELINE|DT_VCENTER);
    RECT sr={r.left+S(14),r.top+S(58),r.right-S(10),r.bottom-S(8)};
    draw_text(dc,sub,sr,COL_MUTED,g_font_small,DT_LEFT|DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS);
}
static void draw_chart(HDC dc,RECT area,const wchar_t *title,COLORREF color,int metric,double fixedmax){
    card(dc,area);
    RECT tr={area.left+S(14),area.top+S(8),area.right-S(14),area.top+S(28)};
    draw_text(dc,title,tr,COL_INK,g_font_label,DT_LEFT|DT_SINGLELINE|DT_VCENTER);
    RECT plot={area.left+S(44),area.top+S(34),area.right-S(16),area.bottom-S(26)};
    int pw=plot.right-plot.left, ph=plot.bottom-plot.top;
    if(pw<20||ph<20) return;
    double maxv=fixedmax;
    int n=g_sample_count; if(n>CHART_POINTS)n=CHART_POINTS;
    double vals[CHART_POINTS];
    EnterCriticalSection(&g_cs);
    for(int i=0;i<n;i++){
        Sample*s=sample_at(g_sample_count-n+i);
        double v = metric==0? s->cpu : metric==1? s->ram_pct : (s->net_down+s->net_up);
        vals[i]=v;
        if(fixedmax<=0 && v>maxv) maxv=v;
    }
    LeaveCriticalSection(&g_cs);
    if(fixedmax<=0){ if(maxv<1024)maxv=1024; maxv*=1.15; }
    /* сетка */
    HPEN grid=CreatePen(PS_SOLID,1,COL_LINE); HPEN og=SelectObject(dc,grid);
    for(int g=0;g<=4;g++){
        int y=plot.bottom - ph*g/4;
        MoveToEx(dc,plot.left,y,NULL); LineTo(dc,plot.right,y);
        wchar_t lab[32];
        if(fixedmax>0) swprintf(lab,32,L"%d",g*25);
        else { double v=maxv*g/4; if(v>=1048576)swprintf(lab,32,L"%.1fМ",v/1048576); else swprintf(lab,32,L"%.0fК",v/1024); }
        RECT lr={area.left+S(4),y-S(8),plot.left-S(4),y+S(8)};
        draw_text(dc,lab,lr,COL_MUTED,g_font_small,DT_RIGHT|DT_SINGLELINE|DT_VCENTER);
    }
    SelectObject(dc,og); DeleteObject(grid);
    if(n>=2){
        POINT pts[CHART_POINTS];
        for(int i=0;i<n;i++){
            int x=plot.left + (int)((double)i*pw/(CHART_POINTS-1));
            if(n<CHART_POINTS) x=plot.right - (int)((double)(n-1-i)*pw/(CHART_POINTS-1));
            double v=vals[i]; if(v<0)v=0; if(v>maxv)v=maxv;
            int y=plot.bottom - (int)(v/maxv*ph);
            pts[i].x=x; pts[i].y=y;
        }
        HPEN line=CreatePen(PS_SOLID,2,color); HPEN ol=SelectObject(dc,line);
        Polyline(dc,pts,n);
        SelectObject(dc,ol); DeleteObject(line);
        /* текущее значение */
        wchar_t cur[64];
        if(metric==0) swprintf(cur,64,L"%.0f%%",vals[n-1]);
        else if(metric==1) swprintf(cur,64,L"%.0f%%",vals[n-1]);
        else fmt_bytes(vals[n-1],cur,64);
        RECT cr={area.right-S(120),area.top+S(8),area.right-S(14),area.top+S(28)};
        draw_text(dc,cur,cr,color,g_font_label,DT_RIGHT|DT_SINGLELINE|DT_VCENTER);
    }
    RECT xr={plot.left,plot.bottom+S(4),plot.right,area.bottom-S(4)};
    draw_text(dc,L"-3 мин",xr,COL_MUTED,g_font_small,DT_LEFT|DT_SINGLELINE);
    draw_text(dc,L"сейчас",xr,COL_MUTED,g_font_small,DT_RIGHT|DT_SINGLELINE);
}
static int recent_alert_severity(void){
    unsigned long long now=GetTickCount64(); int sev=-1;
    EnterCriticalSection(&g_alert_cs);
    for(int i=g_alert_count-1;i>=0 && i>=g_alert_count-20;i--){
        if(now-g_alerts[i].tick<300000){ if(g_alerts[i].severity>sev)sev=g_alerts[i].severity; }
    }
    LeaveCriticalSection(&g_alert_cs);
    return sev;
}
static void paint_header(HDC dc,int cw){
    RECT hr={0,0,cw,S(76)}; fill_rect(dc,hr,COL_HEADER);
    RECT tr={S(24),S(14),cw-S(240),S(42)};
    draw_text(dc,APP_NAME,tr,RGB(255,255,255),g_font_title,DT_LEFT|DT_SINGLELINE|DT_VCENTER);
    RECT sr={S(24),S(44),cw-S(240),S(66)};
    draw_text(dc,L"Монитор ПК и сервисов · без браузера",sr,RGB(148,163,184),g_font_small,DT_LEFT|DT_SINGLELINE|DT_VCENTER);
    int sev=recent_alert_severity();
    COLORREF dot = sev<0? COL_OK : sev==0? COL_ACCENT : sev==1? COL_WARN : COL_BAD;
    const wchar_t *st = sev<0? L"Норма" : sev==0? L"События" : sev==1? L"Внимание" : L"Тревога";
    HBRUSH db=CreateSolidBrush(dot); RECT dr={cw-S(232),S(28),cw-S(220),S(40)};
    Ellipse(dc,dr.left,dr.top,dr.right,dr.bottom); DeleteObject(db);
    RECT stx={cw-S(214),S(24),cw-S(120),S(44)};
    draw_text(dc,st,stx,RGB(226,232,240),g_font_label,DT_LEFT|DT_SINGLELINE|DT_VCENTER);
    wchar_t upd[64];
    if(g_have_latest) swprintf(upd,64,L"%02d:%02d:%02d",g_latest.st.wHour,g_latest.st.wMinute,g_latest.st.wSecond);
    else wcscpy(upd,L"--:--:--");
    RECT ur={cw-S(214),S(46),cw-S(120),S(64)};
    draw_text(dc,upd,ur,RGB(148,163,184),g_font_small,DT_LEFT|DT_SINGLELINE|DT_VCENTER);
}
static void paint_overview(HDC dc,int cw,int ch){
    int pad=S(16), top=S(124), bw=cw-2*pad, gap=S(14);
    Sample s; int have;
    EnterCriticalSection(&g_cs); s=g_latest; have=g_have_latest; LeaveCriticalSection(&g_cs);
    /* KPI */
    int kw=(bw-4*gap)/5, kh=S(86);
    wchar_t v[64],sub[96];
    RECT r;
    r=(RECT){pad,top,pad+kw,top+kh};
    if(have&&s.cpu_valid) swprintf(v,64,L"%.0f%%",s.cpu); else wcscpy(v,L"—");
    SYSTEM_INFO si; GetSystemInfo(&si); swprintf(sub,96,L"%lu лог. ядер",si.dwNumberOfProcessors);
    kpi(dc,r,L"CPU",v,sub,COL_CPU);
    r.left+=kw+gap; r.right+=kw+gap;
    if(have) swprintf(v,64,L"%.0f%%",s.ram_pct); else wcscpy(v,L"—");
    swprintf(sub,96,L"%.1f / %.0f ГБ",s.ram_used_mb/1024,s.ram_total_mb/1024);
    kpi(dc,r,L"Память",v,sub,COL_RAM);
    r.left+=kw+gap; r.right+=kw+gap;
    if(have) swprintf(v,64,L"%.0f%%",s.disk_pct); else wcscpy(v,L"—");
    swprintf(sub,96,L"свободно %.0f ГБ",s.disk_free_gb);
    kpi(dc,r,L"Диск",v,sub,COL_INK);
    r.left+=kw+gap; r.right+=kw+gap;
    wchar_t dn[32],up[32]; fmt_bytes(s.net_down,dn,32); fmt_bytes(s.net_up,up,32);
    swprintf(v,64,L"%s",dn); swprintf(sub,96,L"вверх %s",up);
    kpi(dc,r,L"Сеть ↓",v,sub,COL_NET);
    r.left+=kw+gap; r.right=pad+bw;
    fmt_uptime(s.uptime,v,64); swprintf(sub,96,L"процессов %lu",s.proc_count);
    kpi(dc,r,L"Аптайм",v,sub,COL_INK);
    /* графики */
    int cy=top+kh+S(14), chh=S(210), cwid=(bw-gap)/2;
    RECT c1={pad,cy,pad+cwid,cy+chh};
    RECT c2={pad+cwid+gap,cy,pad+bw,cy+chh};
    draw_chart(dc,c1,L"Загрузка CPU, %",COL_CPU,0,100);
    draw_chart(dc,c2,L"Использование памяти, %",COL_RAM,1,100);
    /* события */
    int ay=cy+chh+S(14);
    RECT ar={pad,ay,pad+bw,ch-S(16)};
    card(dc,ar);
    RECT at={pad+S(14),ay+S(8),pad+bw-S(14),ay+S(28)};
    draw_text(dc,L"Последние события",at,COL_INK,g_font_label,DT_LEFT|DT_SINGLELINE|DT_VCENTER);
    EnterCriticalSection(&g_alert_cs);
    int shown=0, y=ay+S(34);
    for(int i=g_alert_count-1;i>=0 && shown<6;i--,shown++){
        Alert*a=&g_alerts[i];
        wchar_t line[400];
        swprintf(line,400,L"%02d:%02d:%02d  [%s]  %s",a->st.wHour,a->st.wMinute,a->st.wSecond,a->metric,a->message);
        COLORREF c = a->severity>=2? COL_BAD : a->severity==1? COL_WARN : COL_MUTED;
        RECT lr={pad+S(14),y,pad+bw-S(14),y+S(20)};
        draw_text(dc,line,lr,c,g_font_small,DT_LEFT|DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS);
        y+=S(22);
    }
    if(g_alert_count==0){
        RECT lr={pad+S(14),y,pad+bw-S(14),y+S(20)};
        draw_text(dc,L"Аномалий и сбоев не обнаружено.",lr,COL_MUTED,g_font_small,DT_LEFT|DT_SINGLELINE|DT_VCENTER);
    }
    LeaveCriticalSection(&g_alert_cs);
}
static void paint_all(HWND hwnd,HDC dc){
    RECT r; GetClientRect(hwnd,&r); int cw=r.right,ch=r.bottom;
    HBITMAP bmp=CreateCompatibleBitmap(dc,cw,ch);
    HDC mem=CreateCompatibleDC(dc); HBITMAP old=SelectObject(mem,bmp);
    fill_rect(mem,r,COL_BG);
    paint_header(mem,cw);
    if(g_tab_index==0) paint_overview(mem,cw,ch);
    BitBlt(dc,0,0,cw,ch,mem,0,0,SRCCOPY);
    SelectObject(mem,old); DeleteDC(mem); DeleteObject(bmp);
}

/* ================= обновление списков ================= */
static int proc_cmp(const void*a,const void*b){
    const ProcInfo*x=a,*y=b; double d=0;
    switch(g_proc_sort_col){
        case 0: d=(double)wcscmp(x->name,y->name); break;
        case 1: d=(double)x->pid-(double)y->pid; break;
        case 2: d=x->cpu-y->cpu; break;
        default: d=x->mem_mb-y->mem_mb; break;
    }
    if(g_proc_sort_desc) d=-d;
    return d<0?-1:d>0?1:0;
}
static void update_proc_list(void){
    ProcInfo local[MAX_PROCS]; int n;
    EnterCriticalSection(&g_proc_cs); n=g_proc_count; memcpy(local,g_procs,n*sizeof(ProcInfo)); LeaveCriticalSection(&g_proc_cs);
    qsort(local,n,sizeof(ProcInfo),proc_cmp);
    SendMessage(g_proc_list,WM_SETREDRAW,FALSE,0);
    ListView_DeleteAllItems(g_proc_list);
    wchar_t buf[64];
    for(int i=0;i<n;i++){
        LVITEMW it; memset(&it,0,sizeof(it)); it.mask=LVIF_TEXT|LVIF_PARAM; it.iItem=i; it.pszText=local[i].name; it.lParam=local[i].pid;
        ListView_InsertItem(g_proc_list,&it);
        swprintf(buf,64,L"%lu",local[i].pid); ListView_SetItemText(g_proc_list,i,1,buf);
        swprintf(buf,64,L"%.1f",local[i].cpu); ListView_SetItemText(g_proc_list,i,2,buf);
        swprintf(buf,64,L"%.1f",local[i].mem_mb); ListView_SetItemText(g_proc_list,i,3,buf);
    }
    SendMessage(g_proc_list,WM_SETREDRAW,TRUE,0);
    InvalidateRect(g_proc_list,NULL,FALSE);
}
static void update_net_list(void){
    AdapterInfo local[MAX_ADAPTERS]; int n;
    EnterCriticalSection(&g_net_cs); n=g_adapter_count; memcpy(local,g_adapters,n*sizeof(AdapterInfo)); LeaveCriticalSection(&g_net_cs);
    SendMessage(g_net_list,WM_SETREDRAW,FALSE,0);
    ListView_DeleteAllItems(g_net_list);
    wchar_t b1[32],b2[32],t1[32],t2[32];
    for(int i=0;i<n;i++){
        LVITEMW it; memset(&it,0,sizeof(it)); it.mask=LVIF_TEXT; it.iItem=i; it.pszText=local[i].name;
        ListView_InsertItem(g_net_list,&it);
        ListView_SetItemText(g_net_list,i,1,local[i].ip[0]?local[i].ip:L"—");
        ListView_SetItemText(g_net_list,i,2,local[i].up?L"активен":L"отключён");
        fmt_bytes(local[i].down,b1,32); fmt_bytes(local[i].up_bps,b2,32);
        ListView_SetItemText(g_net_list,i,3,b1); ListView_SetItemText(g_net_list,i,4,b2);
        swprintf(t1,32,L"%.2f ГБ",local[i].in_oct/1073741824.0);
        swprintf(t2,32,L"%.2f ГБ",local[i].out_oct/1073741824.0);
        ListView_SetItemText(g_net_list,i,5,t1); ListView_SetItemText(g_net_list,i,6,t2);
    }
    SendMessage(g_net_list,WM_SETREDRAW,TRUE,0);
    InvalidateRect(g_net_list,NULL,FALSE);
    wchar_t info[160];
    swprintf(info,160,L"Адаптеров: %d · активных TCP-сессий: %lu",n,g_latest.tcp_count);
    SetWindowTextW(g_lbl_net,info);
}
static void update_check_list(void){
    CheckItem local[MAX_CHECKS]; int n;
    EnterCriticalSection(&g_check_cs); n=g_check_count; memcpy(local,g_checks,n*sizeof(CheckItem)); LeaveCriticalSection(&g_check_cs);
    SendMessage(g_check_list,WM_SETREDRAW,FALSE,0);
    ListView_DeleteAllItems(g_check_list);
    wchar_t buf[64],tm[32];
    for(int i=0;i<n;i++){
        LVITEMW it; memset(&it,0,sizeof(it)); it.mask=LVIF_TEXT; it.iItem=i;
        it.pszText=local[i].type==0?L"HTTP":L"TCP";
        ListView_InsertItem(g_check_list,&it);
        ListView_SetItemText(g_check_list,i,1,local[i].target);
        const wchar_t *st = local[i].ok<0?L"…":local[i].ok?L"OK":L"DOWN";
        ListView_SetItemText(g_check_list,i,2,(LPWSTR)st);
        if(local[i].ok>=0){ swprintf(buf,64,L"%lu мс",local[i].latency); ListView_SetItemText(g_check_list,i,3,buf); }
        else ListView_SetItemText(g_check_list,i,3,L"—");
        if(local[i].type==0&&local[i].code){ swprintf(buf,64,L"%lu",local[i].code); ListView_SetItemText(g_check_list,i,4,buf); }
        else ListView_SetItemText(g_check_list,i,4,L"—");
        if(local[i].last_tick){ swprintf(tm,32,L"%02d:%02d:%02d",local[i].last.wHour,local[i].last.wMinute,local[i].last.wSecond); ListView_SetItemText(g_check_list,i,5,tm); }
        else ListView_SetItemText(g_check_list,i,5,L"—");
    }
    SendMessage(g_check_list,WM_SETREDRAW,TRUE,0);
    InvalidateRect(g_check_list,NULL,FALSE);
}
static void update_alert_list(void){
    Alert local[MAX_ALERTS]; int n;
    EnterCriticalSection(&g_alert_cs); n=g_alert_count; memcpy(local,g_alerts,n*sizeof(Alert)); LeaveCriticalSection(&g_alert_cs);
    SendMessage(g_alert_list,WM_SETREDRAW,FALSE,0);
    ListView_DeleteAllItems(g_alert_list);
    wchar_t tm[32],v[48],b[48],z[32];
    for(int i=0;i<n;i++){
        Alert*a=&local[n-1-i];
        LVITEMW it; memset(&it,0,sizeof(it)); it.mask=LVIF_TEXT; it.iItem=i;
        swprintf(tm,32,L"%02d:%02d:%02d",a->st.wHour,a->st.wMinute,a->st.wSecond);
        it.pszText=tm; ListView_InsertItem(g_alert_list,&it);
        ListView_SetItemText(g_alert_list,i,1,a->metric);
        swprintf(v,48,L"%.1f",a->value); ListView_SetItemText(g_alert_list,i,2,v);
        swprintf(b,48,L"%.1f",a->baseline); ListView_SetItemText(g_alert_list,i,3,b);
        swprintf(z,32,L"%.1f",a->z); ListView_SetItemText(g_alert_list,i,4,z);
        ListView_SetItemText(g_alert_list,i,5,a->message);
    }
    SendMessage(g_alert_list,WM_SETREDRAW,TRUE,0);
    InvalidateRect(g_alert_list,NULL,FALSE);
}

/* ================= экспорт ================= */
static int save_dialog(HWND hwnd,wchar_t *path,int n,const wchar_t *filter,const wchar_t *def){
    OPENFILENAMEW of; memset(&of,0,sizeof(of));
    path[0]=0; wcsncpy(path,def,n-1);
    of.lStructSize=sizeof(of); of.hwndOwner=hwnd; of.lpstrFilter=filter;
    of.lpstrFile=path; of.nMaxFile=n; of.Flags=OFN_OVERWRITEPROMPT|OFN_PATHMUSTEXIST;
    of.lpstrDefExt=L"csv";
    return GetSaveFileNameW(&of);
}
static void export_history(HWND hwnd){
    wchar_t path[MAX_PATH],def[64];
    SYSTEMTIME st; GetLocalTime(&st);
    swprintf(def,64,L"pcguard_%04d%02d%02d_%02d%02d.csv",st.wYear,st.wMonth,st.wDay,st.wHour,st.wMinute);
    if(!save_dialog(hwnd,path,MAX_PATH,L"CSV (*.csv)\0*.csv\0",def)) return;
    FILE*f=_wfopen(path,L"w, ccs=UTF-8"); if(!f){MessageBoxW(hwnd,L"Не удалось создать файл",APP_NAME,MB_ICONERROR);return;}
    fwprintf(f,L"timestamp,cpu_pct,ram_pct,ram_used_mb,disk_pct,disk_free_gb,net_down_bps,net_up_bps,processes,tcp_sessions\n");
    EnterCriticalSection(&g_cs);
    for(int i=0;i<g_sample_count;i++){
        Sample*s=sample_at(i);
        fwprintf(f,L"%04d-%02d-%02dT%02d:%02d:%02d,%.2f,%.2f,%.1f,%.2f,%.1f,%.0f,%.0f,%lu,%lu\n",
            s->st.wYear,s->st.wMonth,s->st.wDay,s->st.wHour,s->st.wMinute,s->st.wSecond,
            s->cpu,s->ram_pct,s->ram_used_mb,s->disk_pct,s->disk_free_gb,s->net_down,s->net_up,s->proc_count,s->tcp_count);
    }
    LeaveCriticalSection(&g_cs); fclose(f);
    MessageBoxW(hwnd,L"История сохранена.",APP_NAME,MB_ICONINFORMATION);
}
static void export_alerts(HWND hwnd){
    wchar_t path[MAX_PATH];
    if(!save_dialog(hwnd,path,MAX_PATH,L"CSV (*.csv)\0*.csv\0",L"pcguard_events.csv")) return;
    FILE*f=_wfopen(path,L"w, ccs=UTF-8"); if(!f){MessageBoxW(hwnd,L"Не удалось создать файл",APP_NAME,MB_ICONERROR);return;}
    fwprintf(f,L"timestamp,metric,severity,value,baseline,z,message\n");
    EnterCriticalSection(&g_alert_cs);
    for(int i=0;i<g_alert_count;i++){
        Alert*a=&g_alerts[i];
        fwprintf(f,L"%04d-%02d-%02dT%02d:%02d:%02d,%s,%d,%.2f,%.2f,%.2f,%s\n",
            a->st.wYear,a->st.wMonth,a->st.wDay,a->st.wHour,a->st.wMinute,a->st.wSecond,
            a->metric,a->severity,a->value,a->baseline,a->z,a->message);
    }
    LeaveCriticalSection(&g_alert_cs); fclose(f);
    MessageBoxW(hwnd,L"События сохранены.",APP_NAME,MB_ICONINFORMATION);
}
static void export_snapshot(HWND hwnd){
    wchar_t path[MAX_PATH],def[64];
    SYSTEMTIME st; GetLocalTime(&st);
    swprintf(def,64,L"pcguard_snapshot_%04d%02d%02d_%02d%02d.txt",st.wYear,st.wMonth,st.wDay,st.wHour,st.wMinute);
    if(!save_dialog(hwnd,path,MAX_PATH,L"Текст (*.txt)\0*.txt\0",def)) return;
    FILE*f=_wfopen(path,L"w, ccs=UTF-8"); if(!f){MessageBoxW(hwnd,L"Не удалось создать файл",APP_NAME,MB_ICONERROR);return;}
    Sample s; EnterCriticalSection(&g_cs); s=g_latest; LeaveCriticalSection(&g_cs);
    fwprintf(f,L"PC Guard — снимок системы\nДата: %04d-%02d-%02d %02d:%02d:%02d\n\n",st.wYear,st.wMonth,st.wDay,st.wHour,st.wMinute,st.wSecond);
    fwprintf(f,L"CPU: %.1f%%\nПамять: %.1f%% (%.1f / %.0f МБ)\nДиск: %.1f%% (свободно %.0f ГБ)\n",s.cpu,s.ram_pct,s.ram_used_mb,s.ram_total_mb,s.disk_pct,s.disk_free_gb);
    wchar_t dn[32],up[32]; fmt_bytes(s.net_down,dn,32); fmt_bytes(s.net_up,up,32);
    fwprintf(f,L"Сеть: вниз %s, вверх %s\nАптайм: %llu с\nПроцессов: %lu\nTCP-сессий: %lu\n\n",dn,up,s.uptime,s.proc_count,s.tcp_count);
    fwprintf(f,L"Топ процессов по памяти:\n");
    ProcInfo local[MAX_PROCS]; int n;
    EnterCriticalSection(&g_proc_cs); n=g_proc_count; memcpy(local,g_procs,n*sizeof(ProcInfo)); LeaveCriticalSection(&g_proc_cs);
    g_proc_sort_col=3; g_proc_sort_desc=1; qsort(local,n,sizeof(ProcInfo),proc_cmp);
    for(int i=0;i<n&&i<25;i++) fwprintf(f,L"  %-32s PID %-7lu CPU %5.1f%%  RAM %8.1f МБ\n",local[i].name,local[i].pid,local[i].cpu,local[i].mem_mb);
    fwprintf(f,L"\nПроверки сервисов:\n");
    CheckItem lc[MAX_CHECKS]; int nc;
    EnterCriticalSection(&g_check_cs); nc=g_check_count; memcpy(lc,g_checks,nc*sizeof(CheckItem)); LeaveCriticalSection(&g_check_cs);
    for(int i=0;i<nc;i++) fwprintf(f,L"  [%s] %s — %s, %lu мс\n",lc[i].type?L"TCP":L"HTTP",lc[i].target,lc[i].ok?L"OK":L"DOWN",lc[i].latency);
    fclose(f);
    MessageBoxW(hwnd,L"Снимок сохранён.",APP_NAME,MB_ICONINFORMATION);
}

/* ================= команды ================= */
static void kill_selected(HWND hwnd){
    int sel=ListView_GetNextItem(g_proc_list,-1,LVNI_SELECTED);
    if(sel<0){MessageBoxW(hwnd,L"Выберите процесс в списке.",APP_NAME,MB_ICONINFORMATION);return;}
    LVITEMW it; memset(&it,0,sizeof(it)); it.mask=LVIF_PARAM|LVIF_TEXT; it.iItem=sel;
    wchar_t name[260]; it.pszText=name; it.cchTextMax=259;
    ListView_GetItem(g_proc_list,&it);
    DWORD pid=(DWORD)it.lParam;
    wchar_t msg[400]; swprintf(msg,400,L"Завершить процесс %s (PID %lu)?\nНесохранённые данные будут потеряны.",name,pid);
    if(MessageBoxW(hwnd,msg,APP_NAME,MB_YESNO|MB_ICONWARNING)!=IDYES) return;
    HANDLE h=OpenProcess(PROCESS_TERMINATE,FALSE,pid);
    if(!h){MessageBoxW(hwnd,L"Нет прав на завершение этого процесса.",APP_NAME,MB_ICONERROR);return;}
    BOOL ok=TerminateProcess(h,1); CloseHandle(h);
    MessageBoxW(hwnd,ok?L"Процесс завершён.":L"Не удалось завершить процесс.",APP_NAME,ok?MB_ICONINFORMATION:MB_ICONERROR);
    collect_processes(); update_proc_list();
}
static void add_check(HWND hwnd,int type){
    HWND edit=type==0?g_http_edit:g_tcp_edit;
    wchar_t val[512]; GetWindowTextW(edit,val,511);
    if(!val[0]) return;
    EnterCriticalSection(&g_check_cs);
    if(g_check_count>=MAX_CHECKS){LeaveCriticalSection(&g_check_cs);MessageBoxW(hwnd,L"Достигнут лимит проверок.",APP_NAME,MB_ICONWARNING);return;}
    for(int i=0;i<g_check_count;i++) if(g_checks[i].type==type&&wcscmp(g_checks[i].target,val)==0){
        LeaveCriticalSection(&g_check_cs); SetWindowTextW(edit,L""); return; }
    CheckItem*c=&g_checks[g_check_count++]; memset(c,0,sizeof(*c));
    c->type=type; wcsncpy(c->target,val,511); c->ok=-1; c->prev_ok=-1;
    save_checks();
    LeaveCriticalSection(&g_check_cs);
    SetWindowTextW(edit,L""); SetEvent(g_check_event); update_check_list();
}
static void del_check(HWND hwnd){
    int sel=ListView_GetNextItem(g_check_list,-1,LVNI_SELECTED);
    if(sel<0){MessageBoxW(hwnd,L"Выберите проверку в списке.",APP_NAME,MB_ICONINFORMATION);return;}
    EnterCriticalSection(&g_check_cs);
    if(sel<g_check_count){
        memmove(g_checks+sel,g_checks+sel+1,(g_check_count-sel-1)*sizeof(CheckItem));
        g_check_count--; save_checks();
    }
    LeaveCriticalSection(&g_check_cs);
    update_check_list();
}
static int autostart_enabled(void){
    HKEY k; int on=0;
    if(RegOpenKeyExW(HKEY_CURRENT_USER,L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",0,KEY_READ,&k)==ERROR_SUCCESS){
        wchar_t buf[MAX_PATH]; DWORD sz=sizeof(buf),type;
        if(RegQueryValueExW(k,L"PCGuard",NULL,&type,(BYTE*)buf,&sz)==ERROR_SUCCESS) on=1;
        RegCloseKey(k);
    }
    return on;
}
static void toggle_autostart(HWND hwnd){
    HKEY k;
    if(RegOpenKeyExW(HKEY_CURRENT_USER,L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",0,KEY_SET_VALUE,&k)!=ERROR_SUCCESS){
        MessageBoxW(hwnd,L"Нет доступа к реестру.",APP_NAME,MB_ICONERROR);return; }
    if(autostart_enabled()){ RegDeleteValueW(k,L"PCGuard"); }
    else{ wchar_t exe[MAX_PATH]; GetModuleFileNameW(NULL,exe,MAX_PATH);
        RegSetValueExW(k,L"PCGuard",0,REG_SZ,(BYTE*)exe,(DWORD)((wcslen(exe)+1)*sizeof(wchar_t))); }
    RegCloseKey(k);
    SetWindowTextW(g_autostart,autostart_enabled()?L"Автозапуск: вкл":L"Автозапуск: выкл");
}
static void set_interval(HWND hwnd){
    wchar_t buf[32]; GetWindowTextW(g_interval_edit,buf,31);
    int v=_wtoi(buf); if(v<5)v=5; if(v>300)v=300;
    g_check_interval=v; save_checks();
    swprintf(buf,32,L"%d",v); SetWindowTextW(g_interval_edit,buf);
    SetEvent(g_check_event);
}

/* ================= шрифты / пути ================= */
static void create_fonts(void){
    if(g_font_small)DeleteObject(g_font_small);
    if(g_font_label)DeleteObject(g_font_label);
    if(g_font_value)DeleteObject(g_font_value);
    if(g_font_title)DeleteObject(g_font_title);
    g_font_small=CreateFontW(-S(12),0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH,L"Segoe UI");
    g_font_label=CreateFontW(-S(14),0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH,L"Segoe UI");
    g_font_value=CreateFontW(-S(24),0,0,0,FW_SEMIBOLD,0,0,0,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH,L"Segoe UI");
    g_font_title=CreateFontW(-S(24),0,0,0,FW_SEMIBOLD,0,0,0,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH,L"Segoe UI");
}
static void init_paths(void){
    wchar_t appdata[MAX_PATH];
    if(SHGetFolderPathW(NULL,CSIDL_APPDATA,NULL,0,appdata)!=S_OK) wcscpy(appdata,L".");
    swprintf(g_app_dir,MAX_PATH,L"%s\\PCGuard",appdata);
    CreateDirectoryW(g_app_dir,NULL);
    swprintf(g_ini_path,MAX_PATH,L"%s\\checks.ini",g_app_dir);
    swprintf(g_log_path,MAX_PATH,L"%s\\pcguard.log",g_app_dir);
}

/* ================= оконная процедура ================= */
static LRESULT CALLBACK WndProc(HWND hwnd,UINT msg,WPARAM wp,LPARAM lp){
    switch(msg){
    case WM_CREATE:
        g_hwnd=hwnd;
        g_dpi=GetDpiForWindow(hwnd);
        if(g_dpi<96)g_dpi=96;
        create_fonts();
        create_controls(hwnd);
        layout(hwnd);
        show_tab(0);
        SetWindowTextW(g_interval_edit,(swprintf(g_status,128,L"%d",g_check_interval),g_status));
        SetWindowTextW(g_autostart,autostart_enabled()?L"Автозапуск: вкл":L"Автозапуск: выкл");
        g_stop_event=CreateEventW(NULL,TRUE,FALSE,NULL);
        g_check_event=CreateEventW(NULL,FALSE,FALSE,NULL);
        g_sampler_thread=CreateThread(NULL,0,sampler_thread,NULL,0,NULL);
        g_check_thread=CreateThread(NULL,0,check_thread,NULL,0,NULL);
        return 0;
    case WM_SIZE:
        layout(hwnd); InvalidateRect(hwnd,NULL,FALSE); return 0;
    case WM_GETMINMAXINFO:{
        MINMAXINFO*mm=(MINMAXINFO*)lp; mm->ptMinTrackSize.x=S(980); mm->ptMinTrackSize.y=S(640); return 0; }
    case WM_ERASEBKGND: return 1;
    case WM_PAINT:{
        PAINTSTRUCT ps; HDC dc=BeginPaint(hwnd,&ps); paint_all(hwnd,dc); EndPaint(hwnd,&ps); return 0; }
    case WM_NOTIFY:{
        NMHDR*nm=(NMHDR*)lp;
        if(nm->hwndFrom==g_tab && nm->code==TCN_SELCHANGE){ show_tab((int)SendMessage(g_tab,TCM_GETCURSEL,0,0)); return 0; }
        if(nm->hwndFrom==g_proc_list && nm->code==LVN_COLUMNCLICK){
            NMLISTVIEW*nl=(NMLISTVIEW*)lp;
            if(g_proc_sort_col==nl->iSubItem) g_proc_sort_desc=!g_proc_sort_desc;
            else { g_proc_sort_col=nl->iSubItem; g_proc_sort_desc=1; }
            update_proc_list(); return 0;
        }
        break; }
    case WM_COMMAND:
        switch(LOWORD(wp)){
        case IDC_EXPORT: export_history(hwnd); return 0;
        case IDC_SNAPSHOT: export_snapshot(hwnd); return 0;
        case IDC_PROC_REFRESH: collect_processes(); update_proc_list(); return 0;
        case IDC_PROC_KILL: kill_selected(hwnd); return 0;
        case IDC_NET_REFRESH: collect_network(); update_net_list(); return 0;
        case IDC_HTTP_ADD: add_check(hwnd,0); return 0;
        case IDC_TCP_ADD: add_check(hwnd,1); return 0;
        case IDC_CHECK_DEL: del_check(hwnd); return 0;
        case IDC_CHECK_NOW: SetEvent(g_check_event); return 0;
        case IDC_INTERVAL_SET: set_interval(hwnd); return 0;
        case IDC_AUTOSTART: toggle_autostart(hwnd); return 0;
        case IDC_ALERT_CLEAR:
            EnterCriticalSection(&g_alert_cs); g_alert_count=0; LeaveCriticalSection(&g_alert_cs);
            g_alert_seen=0; update_alert_list(); return 0;
        case IDC_ALERT_EXPORT: export_alerts(hwnd); return 0;
        }
        break;
    case WM_APP_UPDATE:
        if(g_tab_index==1 && g_tick%2==0) update_proc_list();
        else if(g_tab_index==2 && g_tick%2==0) update_net_list();
        else if(g_tab_index==3) update_check_list();
        else if(g_tab_index==4){
            EnterCriticalSection(&g_alert_cs); int c=g_alert_count; LeaveCriticalSection(&g_alert_cs);
            if(c!=g_alert_seen){ g_alert_seen=c; update_alert_list(); }
        }
        InvalidateRect(hwnd,NULL,FALSE);
        return 0;
    case WM_APP_CHECKDONE:
        if(g_tab_index==3) update_check_list();
        InvalidateRect(hwnd,NULL,FALSE);
        return 0;
    case WM_DPICHANGED:{
        g_dpi=HIWORD(wp); create_fonts();
        RECT*sr=(RECT*)lp; SetWindowPos(hwnd,NULL,sr->left,sr->top,sr->right-sr->left,sr->bottom-sr->top,SWP_NOZORDER|SWP_NOACTIVATE);
        layout(hwnd); InvalidateRect(hwnd,NULL,FALSE); return 0; }
    case WM_CLOSE:
        g_running=0; SetEvent(g_stop_event); SetEvent(g_check_event);
        if(g_sampler_thread)WaitForSingleObject(g_sampler_thread,3000);
        if(g_check_thread)WaitForSingleObject(g_check_thread,6000);
        DestroyWindow(hwnd); return 0;
    case WM_DESTROY:
        PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(hwnd,msg,wp,lp);
}

int WINAPI wWinMain(HINSTANCE hInst,HINSTANCE hPrev,PWSTR cmd,int nShow){
    (void)hPrev;(void)cmd;
    HANDLE mutex=CreateMutexW(NULL,TRUE,L"PCGuard_SingleInstance");
    if(mutex && GetLastError()==ERROR_ALREADY_EXISTS){
        MessageBoxW(NULL,L"PC Guard уже запущен.",APP_NAME,MB_ICONINFORMATION); return 0; }
    g_inst=hInst;
    WSADATA wsa; WSAStartup(MAKEWORD(2,2),&wsa);
    InitializeCriticalSection(&g_cs); InitializeCriticalSection(&g_proc_cs);
    InitializeCriticalSection(&g_net_cs); InitializeCriticalSection(&g_check_cs);
    InitializeCriticalSection(&g_alert_cs);
    init_paths(); load_checks(); ensure_default_checks();
    log_line(L"PC Guard запущен");
    INITCOMMONCONTROLSEX ic={sizeof(ic),ICC_TAB_CLASSES|ICC_LISTVIEW_CLASSES|ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&ic);
    WNDCLASSW wc; memset(&wc,0,sizeof(wc));
    wc.lpfnWndProc=WndProc; wc.hInstance=hInst; wc.hCursor=LoadCursorW(NULL,IDC_ARROW);
    wc.hIcon=LoadIconW(hInst,MAKEINTRESOURCEW(1));
    if(!wc.hIcon)wc.hIcon=LoadIconW(NULL,IDI_APPLICATION);
    wc.lpszClassName=L"PCGuardMain"; wc.style=CS_HREDRAW|CS_VREDRAW;
    RegisterClassW(&wc);
    HWND hwnd=CreateWindowExW(0,L"PCGuardMain",APP_NAME,WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT,CW_USEDEFAULT,1180,780,NULL,NULL,hInst,NULL);
    if(!hwnd){ MessageBoxW(NULL,L"Не удалось создать окно.",APP_NAME,MB_ICONERROR); return 1; }
    ShowWindow(hwnd,nShow); UpdateWindow(hwnd);
    MSG m;
    while(GetMessageW(&m,NULL,0,0)>0){ TranslateMessage(&m); DispatchMessageW(&m); }
    DeleteCriticalSection(&g_cs); DeleteCriticalSection(&g_proc_cs);
    DeleteCriticalSection(&g_net_cs); DeleteCriticalSection(&g_check_cs); DeleteCriticalSection(&g_alert_cs);
    WSACleanup();
    if(mutex)CloseHandle(mutex);
    return (int)m.wParam;
}
