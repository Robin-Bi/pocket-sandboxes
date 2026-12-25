/* TechCraft core offline dataset — 100% public computer science & engineering knowledge */
window.TC_CORE = {
  MYSTERY_DECK: [
    {
      id: "tc-m01",
      title: "Kubernetes Pod 频繁 Exit 137，但节点 free -h 还有 60% 空闲内存",
      category: "Linux/容器",
      tag: "OOM",
      severity: "crit",
      symptom: "某 Java/Go 服务容器每隔几十分钟无日志闪退，kubectl describe 显示 Last State: Terminated / Reason: OOMKilled (Exit Code 137)，但宿主机监控显示总内存远未耗尽。",
      hypotheses: [
        "宿主机物理内存条 ECC 故障触发内核 panic 强杀进程",
        "容器触及 cgroup v2 memory.max 硬上限，计入了未及时回收的 Page Cache/匿名页，触发局部 OOM Killer",
        "DNS 解析超时导致 Kubernetes livenessProbe 误判并发送 SIGKILL"
      ],
      correctIndex: 1,
      rootCause: "容器内存隔离由 cgroup v2 控制：memory.current = 匿名页(RSS) + 文件页缓存(Page Cache) + 内核 Slab。进程读写大文件或堆内存未按 cgroup 上限调优（如 JVM 未设 MaxRAMPercentage、Go 未设 GOMEMLIMIT）时，即便宿主机空闲，只要 cgroup 计数超过 memory.max 且无法回收，内核就会向容器内 oom_score 最高进程发 SIGKILL(9) → 退出码 128+9=137。",
      guardrail: "显式对齐运行时软上限（Go: GOMEMLIMIT≈0.8×limit；JVM: -XX:MaxRAMPercentage=75.0）；区分匿名页与活跃文件页告警；避免在容器内用内存盘 /tmp 落大文件。",
      probeCmd: "dmesg -T | grep -iE 'killed process|oom-kill' | tail -n 10\ncat /sys/fs/cgroup/memory.current /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory.events",
      source: "Linux cgroup v2 & 容器 OOM 经典复盘"
    },
    {
      id: "tc-m02",
      title: "高并发压测 P99 突然飙到 1000ms，CPU 和带宽却都很低",
      category: "网络/TCP",
      tag: "Accept Queue",
      severity: "crit",
      symptom: "压测 QPS 上升到 8k 时，大量客户端首包超时或稳定卡顿 1 秒整数倍，但服务端 CPU 不到 25%，网卡吞吐远低于上限。",
      hypotheses: [
        "TCP Accept 全连接队列溢出，叠加 listen backlog / somaxconn 过小触发丢包与 1s SYN 重传退避",
        "TLS 1.3 密钥协商必须等待 NTP 校时完成，导致每秒卡顿一次",
        "文件系统 inode 耗尽导致日志无法滚动写入"
      ],
      correctIndex: 0,
      rootCause: "当应用 accept() 消费速度跟不上三次握手完成速度，已完成握手的连接塞满 Accept 队列（上限取 min(listen(backlog), net.core.somaxconn)）。默认 tcp_abort_on_overflow=0 时内核静默丢弃最后一个 ACK，客户端指数退避（Linux 常见初始 RTO=1s）重传，表现为精准的 1s/3s 长尾毛刺。",
      guardrail: "调大 somaxconn 与应用 backlog（如 4096）并确保足够 worker 快速 accept()；上线前对 ListenOverflows / ListenDrops 建单调递增告警，而非只看平均 CPU。",
      probeCmd: "ss -lnt '( sport = :443 or sport = :8080 )'\nnstat -az | grep -E 'TcpExtListenOverflows|TcpExtListenDrops'",
      source: "Cloudflare / Linux TCP 排障经典案例"
    },
    {
      id: "tc-m03",
      title: "短连接网关报错 Cannot assign requested address，端口看似全空",
      category: "网络/TCP",
      tag: "TIME_WAIT",
      severity: "warn",
      symptom: "内部 HTTP 代理向单个上游固定 IP:端口发起高频短连接，高峰期大量报错 EADDRNOTAVAIL，重启上游无效，但本机 netstat 里 ESTABLISHED 数量很少。",
      hypotheses: [
        "本地临时端口池 (ip_local_port_range) 被大量面向同一四元组的 TIME_WAIT 连接占满",
        "上游防火墙将本机 MAC 地址加入了 ARP 黑名单",
        "epoll_wait 返回的 fd 编号超过了 65535 被 uint16 截断"
      ],
      correctIndex: 0,
      rootCause: "主动关闭方会进入 2MSL（Linux 约 60 秒）TIME_WAIT。向同一目标 IP:Port 疯狂新建短连接时，源端口在 ip_local_port_range（默认约 2.8 万个）耗尽，connect() 立刻失败返回 EADDRNOTAVAIL。",
      guardrail: "根本解是启用 HTTP Keep-Alive / gRPC 长连接复用连接池，而非盲目开启已被废弃的 tcp_tw_recycle（NAT 下会丢 SYN）；必要时拓宽 ip_local_port_range 并仅在安全场景按需评估 tcp_tw_reuse。",
      probeCmd: "ss -s\nss -tan state time-wait | awk '{print $4}' | sort | uniq -c | sort -rn | head -n 10\nsysctl net.ipv4.ip_local_port_range",
      source: "高并发网关四元组端口耗尽复盘"
    },
    {
      id: "tc-m04",
      title: "删掉 40GB 大日志后 df -h 依然 100% 满盘，新请求全失败",
      category: "Linux/容器",
      tag: "Deleted FD",
      severity: "crit",
      symptom: "告警磁盘满后运维执行 rm -f app.log，ls 再也看不到该文件，但 df -h 显示可用空间仍是 0，du -sh /* 加起来却远小于磁盘总容量。",
      hypotheses: [
        "ext4 默认延迟回收，需要等待内核 24 小时定时任务自动释放数据块",
        "仍有运行中的进程持有该已删除文件的打开文件描述符(fd)，引用计数未归零，内核不能释放 inode 与数据块",
        "inode 已被软链接占用，必须重启网卡才能刷新块映射"
      ],
      correctIndex: 1,
      rootCause: "POSIX 文件系统中 unlink/rm 仅移除目录项并把硬链接计数减 1；只有当链接计数为 0 且没有任何进程打开该 fd 时，内核才回收磁盘块。日志轮转若未通知进程重开（reopen/USR1），原进程会一直往无名磁盘黑洞里狂写。",
      guardrail: "使用 logrotate copytruncate 或应用内按信号重开日志句柄；紧急止血时用 `: > /proc/<pid>/fd/<n>` 截断（勿再次 rm），并对 df 与 du 差值异常建监控。",
      probeCmd: "lsof +L1 2>/dev/null | head -n 20\nfind /proc/*/fd -lname '*(deleted)' 2>/dev/null | head -n 20",
      source: "Linux VFS 与日志轮转生产经典坑"
    },
    {
      id: "tc-m05",
      title: "一个看似无害的 URL 预览接口，让云主机元数据与临时凭证泄露",
      category: "网络安全",
      tag: "SSRF",
      severity: "crit",
      symptom: "产品上线「粘贴链接自动拉取网页标题」功能，安全巡检发现攻击者通过传入特殊域名或 302 跳转，读出了云服务器 IAM 临时 SecretKey。",
      hypotheses: [
        "仅用字符串前缀黑名单拦 127.0.0.1，未防 DNS Rebinding、302 跳转、十进制/IPv6 映射地址及 IMDSv1 元数据服务 169.254.169.254",
        "前端未对 URL 做 Base64 编码导致 HTTPS 证书失效",
        "HTTP/2 头部压缩自动把服务端环境变量带入了响应体"
      ],
      correctIndex: 0,
      rootCause: "典型 SSRF：校验阶段 DNS 解析为公网 IP，但真正发起 TCP 连接时 TTL=0 切到 169.254.169.254 或 127.0.0.1（DNS Rebinding），或经过 302 重定向绕过初检。若云主机仍开着 IMDSv1（无需会话 Token），一个 GET 就能盗走临时角色凭证。",
      guardrail: "云侧强制升级 IMDSv2（要求 PUT 获取 Token + HopLimit=1）；应用侧解析一次 IP 后校验非回环/私网/链路本地/保留段，**直接固定该 IP 建立连接**并禁用或逐跳重检重定向。",
      probeCmd: "# 验证 IMDSv2 是否已强制开启（应返回 401）\ncurl -s -o /dev/null -w '%{http_code}\\n' --max-time 2 http://169.254.169.254/latest/meta-data/",
      source: "云原生 SSRF 与 IMDS 防护公开复盘"
    },
    {
      id: "tc-m06",
      title: "一次看似正常的正则表达式发布，把全站 API 拖到 100% CPU 宕机",
      category: "网络安全",
      tag: "ReDoS",
      severity: "crit",
      symptom: "Cloudflare 公开复盘经典故障模式：一条用于 WAF 过滤的正则规则上线后，遇到一段含特定重复字符的普通请求文本，全节点 CPU 瞬间飙满 100%，全站 502。",
      hypotheses: [
        "回溯型(Backtracking)正则引擎遇到嵌套量词 (a+)+ 在不匹配时产生指数级 O(2^n) 回溯爆炸",
        "UTF-8 编码自动把 ASCII 字符串放大了 64 倍触发内存带宽瓶颈",
        "CPU L1 缓存行默认只能缓存长度不超过 16 字节的正则表达式"
      ],
      correctIndex: 0,
      rootCause: "PCRE/Java/JS/Python 默认 `re` 采用 NFA 回溯引擎。面对 `(.*a){20}` 或 `([a-zA-Z]+)*$` 等具有歧义分组的正则，只要结尾少一个匹配字符，引擎会穷举所有拆分组合，几十字节输入就能烧光数秒到数小时 CPU。",
      guardrail: "面向不可信输入的匹配优先选用线性时间引擎（Go `regexp` / Rust `regex` / Google `RE2`）；规则上线前用静态检测器扫描嵌套量词，并配独立超时与灰度熔断。",
      probeCmd: "python3 - <<'PY'\nimport re, time\nt0 = time.time()\nre.search(r'^(a+)+$', 'a'*24 + '!')\nprint(f'elapsed={time.time()-t0:.3f}s')\nPY",
      source: "Cloudflare 2019 WAF 正则全球中断公开复盘"
    },
    {
      id: "tc-m07",
      title: "Redis 热点 Key 刚好过期瞬间，数据库 CPU 瞬间炸到 100% 雪崩",
      category: "分布式架构",
      tag: "击穿/惊群",
      severity: "crit",
      symptom: "某明星商品详情页缓存 TTL 到期的同一毫秒，数万并发请求全部判定缓存未命中，直穿 MySQL 导致连接池爆满并连锁拖垮登录接口。",
      hypotheses: [
        "大量并发同时 miss 后无协调回源（Cache Stampede/击穿），叠加无界数据库连接池放大排队雪崩",
        "Redis RDB 快照期间会自动清空所有已过期的字符串 Key 并广播给 MySQL",
        "MySQL 默认只允许每分钟响应 100 次主键查询"
      ],
      correctIndex: 0,
      rootCause: "热点 Key 失效应发「惊群效应」：1 万个请求同时发现 nil 并各自发起同一条重 SQL。当 SQL 耗时因锁/IO 拉长，所有应用线程卡在等 DB 连接，形成正反馈级联故障。",
      guardrail: "三层护栏：① 进程内 singleflight 合并同 Key 回源（或分布式短租约互斥锁）；② 逻辑过期（异步后台刷新不删老值）+ 随机 TTL 抖动；③ 下游 DB 严格有界并发限流与超时降级。",
      probeCmd: "redis-cli --hotkeys --bigkeys\n# Go 示例：singleflight.Group 合并回源请求",
      source: "高并发缓存击穿经典架构复盘"
    },
    {
      id: "tc-m08",
      title: "MySQL RR 隔离级别下，两个医生竟然同时「请假成功」违背了最小在岗约束",
      category: "分布式架构",
      tag: "Write Skew",
      severity: "warn",
      symptom: "业务规则要求「每个科室至少留 1 名值班医生」。事务 A 和 B 在 PostgreSQL/MySQL 默认快照隔离下同时查到有 2 人在岗，分别把自己改为请假并成功提交，最终在岗人数变成 0。",
      hypotheses: [
        "典型的写偏斜(Write Skew)异常：两个事务读同一前提集合，却修改了互不重叠的不同行，快照隔离无法自动互斥",
        "因为 MySQL 的 InnoDB 不支持任何形式的行锁",
        "事务隔离级别必须在客户端浏览器 localStorage 中开启"
      ],
      correctIndex: 0,
      rootCause: "MVCC 快照隔离(Snapshot Isolation)只拦截「同一行写-写冲突」。当 A 修改 Alice 行、B 修改 Bob 行时，二者写集不相交，双方都能基于旧快照提交，破坏跨行不变量（即 Write Skew）。",
      guardrail: "跨行约束需显式加互斥：用 `SELECT ... FOR UPDATE` 锁定共同父行（如科室记录）/使用唯一约束表/物化冲突行，或在支持真可串行化（PostgreSQL `SERIALIZABLE` SSI）下处理重试。",
      probeCmd: "-- 验证时分别在两会话开启 BEGIN -> SELECT count(*) ... FOR UPDATE -> UPDATE -> COMMIT",
      source: "DDIA 第 7 章 · 快照隔离经典反例"
    },
    {
      id: "tc-m09",
      title: "CVE 通告：Log4Shell 式 JNDI/反序列化链为何一行日志就能远程代码执行",
      category: "网络安全",
      tag: "RCE 链",
      severity: "crit",
      symptom: "公开漏洞复盘（如 CVE-2021-44228）显示：攻击者只需在 HTTP User-Agent 填入特定表达式 `${...}`，一旦服务端把它打进日志就能反弹 Shell。",
      hypotheses: [
        "日志框架把不可信数据当作可求值代码模板（数据与指令边界失守），触发 JNDI 远程查找并加载恶意类",
        "HTTP User-Agent 协议天生自带 Root 执行权限",
        "TCP 校验和计算失败会自动把报文交给 bash 解释"
      ],
      correctIndex: 0,
      rootCause: "安全第一性原理：**把不可信数据送进解释器**（SQL 拼接、Shell 拼接、模板求值、表达式日志 lookup、反序列化 gadget）。一旦解析器兼具「动态求值 + 出网加载」，输入即代码。",
      guardrail: "彻底关闭非必要动态 Lookup/反序列化；出网默认白名单阻断（防反弹与远程加载）；最小权限容器 + 只读根文件系统；SBOM 常态化扫描依赖版本。",
      probeCmd: "# 检查运行时是否存在老版本 log4j-core JAR\nfind / -name 'log4j-core-*.jar' 2>/dev/null",
      source: "CISA / Apache 公开漏洞机理剖析"
    },
    {
      id: "tc-m10",
      title: "epoll 边缘触发(ET)上线后，偶发有请求永久卡死再无响应",
      category: "Linux/容器",
      tag: "epoll ET",
      severity: "warn",
      symptom: "将网络层从 epoll LT 改为 ET 后，小包请求一切正常，但遇到大于 4KB 的请求或粘包时，后半段数据迟迟不被处理，直到下次客户端发来新字节才突然动起来。",
      hypotheses: [
        "ET 只在缓冲区状态从不可读变为可读时通知一次，代码未设为非阻塞并循环 read() 直至 EAGAIN，残留字节不再触发新通知",
        "ET 模式下内核禁止 TCP 滑动窗口超过 4KB",
        "epoll_wait 一次最多只能返回一个文件描述符的偶数号字节"
      ],
      correctIndex: 0,
      rootCause: "Level-Triggered(LT) 只要内核接收缓冲区非空就会反复提醒；Edge-Triggered(ET) 只在边沿跃迁时通知 1 次。若一次只读 4KB 而缓冲区里有 6KB，剩下的 2KB 将永远等不到事件（除非对端再发新包）。",
      guardrail: "使用 ET 必须满足两条硬不变量：① fd 设置 `O_NONBLOCK`；② 每次事件循环 `read()/accept()` 直至返回 `EAGAIN / EWOULDBLOCK`（并留意大连接饥饿，公平让出 CPU）。",
      probeCmd: "strace -e trace=epoll_wait,read,accept4 -p <pid> 2>&1 | head -n 30",
      source: "Linux epoll 编程核心陷阱"
    },
    {
      id: "tc-m11",
      title: "双机房网络抖动后，两个主节点同时接受写入导致账本分叉脑裂",
      category: "分布式架构",
      tag: "Split-Brain",
      severity: "crit",
      symptom: "跨机房光纤闪断 15 秒，恢复后发现旧主与新主各自处理了一批客户下单请求，自增订单号与余额状态相互覆盖，造成严重数据不一致。",
      hypotheses: [
        "缺少多数派法定人数(Quorum)与 fencing token 隔离机制，旧主在失联期间仍以为自己是合法 Leader 继续接写",
        "光纤抖动导致 UTC 时钟倒退，使主键索引自动翻倍",
        "DNS TXT 记录默认只能缓存 1 毫秒"
      ],
      correctIndex: 0,
      rootCause: "异步网络中节点无法区分「对方宕机」和「网络分区」。若采用 2 节点主备自动切主且无第三方仲裁，两边都会把自己升为主（Split-Brain）；就算旧主只是 GC 停顿 10 秒醒来，若存储层不校验单调递增的 fencing token（如 Raft term），仍能把过期写打进底层。",
      guardrail: "选举层使用奇数节点 Quorum（3/5 节点容忍 1/2 故障）；存储/资源侧校验单调递增 epoch/fencing token 拒绝陈旧 Leader 写入；对写操作加业务幂等键。",
      probeCmd: "# Raft 关键公式：Q = floor(N/2) + 1；任意两个 Q 集合必至少重叠 1 个节点",
      source: "Raft / 分布式共识与 fencing token 复盘"
    },
    {
      id: "tc-m12",
      title: "Git/CI 看似通过，但生产环境 TLS 证书突然到期全站报红锁",
      category: "网络安全",
      tag: "TLS/PKI",
      severity: "warn",
      symptom: "某对外 HTTPS 网关自动续期脚本运行正常返回 0，但到期日凌晨浏览器和 iOS App 突然全部报错证书无效，只有手工 reload 后才恢复。",
      hypotheses: [
        "续期脚本更新了磁盘上的 PEM 文件，但长驻进程未收到 reload/SIGHUP 仍在内存里服务旧证书，且外部探测未监控实际握手 notAfter",
        "TLS 1.3 要求每 30 分钟手动重启一次操作系统内核",
        "中间证书只在周一到周五有效"
      ],
      correctIndex: 0,
      rootCause: "「写盘成功 ≠ 生效」。证书续期链路常见两大断层：① Nginx/Envoy/Go 服务未热重载证书；② 漏配完整中间证书链（PC 浏览器会靠 AIA 缓存补全，但 iOS/Android 客户端或 curl 会直接校验失败）。",
      guardrail: "所有证书监控一律从**公网真实 TLS 握手**采集 `notAfter` 与链完整性（提前 14/7 天告警）；自动续期后紧接 `reload + 真实握手断言` 闭环。",
      probeCmd: "echo | openssl s_client -servername example.com -connect example.com:443 2>/dev/null | openssl x509 -noout -dates -issuer",
      source: "HTTPS 运维与证书链完整度经典故障"
    }
  ],

  STEPPERS: [
    {
      id: "st-epoll",
      title: "epoll (LT/ET) 与零拷贝 sendfile",
      tag: "Linux I/O",
      desc: "看清单线程如何在 100 万连接中只捞取就绪事件，以及 sendfile 如何绕过用户态两次无谓拷贝。",
      steps: [
        {
          title: "1. epoll_create 创建内核事件表",
          detail: "进程调用 epoll_create1()，内核在内存中分配一颗红黑树(存储监听的 fd)与一条双向链表 rdlist(仅放就绪 fd)。",
          state: { "RB-Tree fd": "0", "rdlist 就绪": "0", "CPU 拷贝": "0 次", "模式": "初始化" },
          cmd: "int epfd = epoll_create1(EPOLL_CLOEXEC);"
        },
        {
          title: "2. 注册非阻塞 Socket 到红黑树",
          detail: "执行 epoll_ctl(ADD) 把连接 fd 挂入红黑树，同时向网卡/协议栈回调队列注册 ep_poll_callback。后续无需像 select 每次全量传入 fd 数组。",
          state: { "RB-Tree fd": "100,000", "rdlist 就绪": "0", "复杂度": "O(log N)", "fd 属性": "O_NONBLOCK" },
          cmd: "fcntl(fd, F_SETFL, flags | O_NONBLOCK);\nepoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev);"
        },
        {
          title: "3. 网卡硬中断 → 软中断唤醒回调",
          detail: "数据包抵达网卡经 DMA 写入内核环形缓冲区，软中断解析 TCP/IP 后触发 ep_poll_callback，把该 fd 节点 O(1) 挂入 rdlist。",
          state: { "DMA 写入": "sk_buff", "rdlist 就绪": "3 个", "遍历无效 fd": "0 个", "触发方式": "事件驱动" },
          cmd: "# 观察软中断与网卡队列压力\ncat /proc/softirqs | grep NET_RX"
        },
        {
          title: "4. epoll_wait 仅拷回就绪子集",
          detail: "线程苏醒后只需读取 rdlist 中的 3 个就绪事件。LT 模式下若读不完内核会重新放回 rdlist；ET 模式下仅边沿通知 1 次，必须读到 EAGAIN。",
          state: { "返回事件数": "3", "ET 必守规则": "循环至 EAGAIN", "LT 风险": "水平重复唤醒", "上下文切换": "1 次" },
          cmd: "while ((n = read(fd, buf, sizeof(buf))) > 0) { ... }\nif (n == -1 && errno != EAGAIN) handle_err();"
        },
        {
          title: "5. sendfile + SG-DMA 零拷贝发送文件",
          detail: "静态文件直发时绕过 read→用户态→write 路径，直接由内核 Page Cache 把物理页描述符交给支持 Scatter-Gather 的网卡 DMA，实现 0 次 CPU 数据拷贝。",
          state: { "用户态拷贝": "0 次", "CPU 数据拷贝": "0 次", "系统切换": "2 次", "瓶颈": "网卡/磁盘带宽" },
          cmd: "sendfile(sock_fd, file_fd, &offset, len);"
        }
      ]
    },
    {
      id: "st-vm-oom",
      title: "缺页中断 → 脏页回写 → cgroup OOM",
      tag: "内存管理",
      desc: "从 malloc 拿到虚拟地址开始，走完物理页分配、脏页回写到容器触发 Exit 137 的完整路径。",
      steps: [
        {
          title: "1. malloc 仅预留虚拟地址空间(VMA)",
          detail: "应用申请 1GB 内存时，Linux 采用乐观延迟分配(Demand Paging)，仅在 mm_struct 登记一段虚拟区间，物理内存消耗几乎为 0。",
          state: { "VIRT": "+1024 MB", "RSS 物理": "0 MB", "页表项 PTE": "Not Present", "系统成本": "极低" },
          cmd: "ps -o pid,vsz,rss,comm -p <pid>"
        },
        {
          title: "2. 首次写入触发 Minor Page Fault",
          detail: "CPU MMU 查 TLB 与页表发现缺页，陷入内核缺页异常处理函数；内核从伙伴系统拿 4KB 物理页清零后建立映射，同时记入 cgroup memory.current。",
          state: { "故障类型": "Minor Fault", "磁盘 I/O": "无", "RSS 物理": "+4 KB/页", "cgroup 计账": "实时累加" },
          cmd: "ps -o pid,min_flt,maj_flt,rss -p <pid>"
        },
        {
          title: "3. 文件读入 Page Cache 与脏页标记",
          detail: "写磁盘默认先写入内核 Page Cache 并标 Dirty，由后台 flusher 线程异步回写，使写请求看似瞬间完成，但也会吃进容器 memory.current。",
          state: { "Page Cache": "增长中", "Dirty Ratio": "接近阈值", "回收优先级": "可回收文件页", "潜在坑": "限额内误触回收" },
          cmd: "cat /sys/fs/cgroup/memory.stat | grep -E 'anon|file '"
        },
        {
          title: "4. 触及 memory.high 软限：直接回收抖动",
          detail: "内存突破 cgroup memory.high 后，内核先不杀进程，而是强行拖慢分配线程做 Direct Reclaim，线上表现为延迟突然锯齿飙升。",
          state: { "memory.high": "触发节流", "P99 延迟": "显著毛刺", "OOM 事件": "0", "可观测指标": "memory.events:high" },
          cmd: "cat /sys/fs/cgroup/memory.events"
        },
        {
          title: "5. 突破 memory.max：OOM Killer 发送 SIGKILL",
          detail: "回收后仍无法满足新页申请时，触发局部 OOM Killer，挑 oom_score 最高进程强杀(SIGKILL=9)，容器退出码 137。",
          state: { "退出码": "137 (128+9)", "信号": "SIGKILL", "宿主机影响": "隔离在容器内", "自愈": "调大限额/限运行时" },
          cmd: "dmesg -T | grep -i 'Memory cgroup out of memory'"
        }
      ]
    },
    {
      id: "st-tcp",
      title: "TCP 三次握手 / 队列溢出 / RST 排障",
      tag: "网络协议栈",
      desc: "把 SYN 队列、Accept 队列、TIME_WAIT 与异常 RST 放进同一张可见状态机。",
      steps: [
        {
          title: "1. SYN 抵达 → 进入半连接 SYN 队列",
          detail: "客户端发 SYN，服务端回 SYN+ACK 并把半连接挂入 SYN Queue。若遭遇 SYN Flood 塞满队列，内核可启用 syncookies 避免丢弃合法握手。",
          state: { "状态": "SYN_RECV", "所在队列": "SYN Queue", "防御机制": "tcp_syncookies", "MTU/MSS": "协商完成" },
          cmd: "sysctl net.ipv4.tcp_max_syn_backlog net.ipv4.tcp_syncookies"
        },
        {
          title: "2. 收到 ACK → 迁入全连接 Accept 队列",
          detail: "客户端回第三次 ACK 后，内核校验队列长度小于 min(backlog, somaxconn) 才迁入 Accept 队列，状态转为 ESTABLISHED。",
          state: { "状态": "ESTABLISHED", "所在队列": "Accept Queue", "上限来源": "min(backlog,somaxconn)", "应用感知": "待 accept()" },
          cmd: "ss -lnt '( sport = :443 )' # 看 Recv-Q vs Send-Q"
        },
        {
          title: "3. Accept 队列满 → 静默丢包与 1s 毛刺",
          detail: "当 Recv-Q == Send-Q 且应用来不及消费，新完成握手的 ACK 被丢弃，客户端 1s 后重传，延迟精确呈整数秒跳跃。",
          state: { "异常": "ListenDrops++", "tcp_abort_on_overflow": "0(静默丢)", "客户端体感": "1s/3s 超时", "排查": "nstat + ss" },
          cmd: "nstat -az | grep -E 'ListenOverflows|ListenDrops'"
        },
        {
          title: "4. 主动关闭 → TIME_WAIT 等 2MSL",
          detail: "为防止旧连接迷途延迟包干扰相同四元组的新连接，并确保最后 ACK 可重传，主动发 FIN 方保持 TIME_WAIT 约 60 秒。",
          state: { "状态": "TIME_WAIT", "持续时间": "2MSL (~60s)", "风险": "短连接端口耗尽", "根治": "连接池 Keep-Alive" },
          cmd: "ss -tan state time-wait | wc -l"
        },
        {
          title: "5. RST 异常中断报文定位",
          detail: "收到 RST 表示对端强行终止连接（如目标端口未监听、防火墙拒绝、向已关闭 socket 写数据或 idle timeout 断开），抓包看标志位 [R]。",
          state: { "标志位": "TCP [R] / [R.]", "常见原因": "无监听/策略断开", "应用报错": "Connection reset", "利器": "tcpdump" },
          cmd: "tcpdump -ni any 'tcp[tcpflags] & tcp-rst != 0' -c 20"
        }
      ]
    },
    {
      id: "st-tls",
      title: "TLS 1.3 1-RTT ECDHE 握手与校验断点",
      tag: "安全传输",
      desc: "为何 TLS 1.3 比 1.2 快 1 个 RTT 且默认获得前向保密(PFS)，以及握手最容易炸在哪一步。",
      steps: [
        {
          title: "1. ClientHello 提前带上 KeyShare",
          detail: "客户端不再空手问候，首包同时附带支持的密码套件、SNI 域名以及预测好椭圆曲线(X25519)的临时公钥，省下整整 1 个 RTT。",
          state: { "RTT 计数": "0 -> 1", "曲线": "X25519", "前向保密": "ECDHE 临时密钥", "暴露字段": "SNI(未开 ECH)" },
          cmd: "openssl s_client -tls1_3 -connect example.com:443 </dev/null"
        },
        {
          title: "2. ServerHello 返回公钥并加密后续消息",
          detail: "服务端选中套件返回自己的 X25519 临时公钥；此时双方已能算出共享密钥，后续证书(Certificate)和签名全部进入加密态。",
          state: { "密钥状态": "Handshake Traffic Secret", "证书可见性": "已加密保护", "淘汰算法": "禁用 RSA 静态交换", "校验点": "ALPN h2/http1.1" },
          cmd: "# 握手后 1.3 的证书内容不再明文飞在公网"
        },
        {
          title: "3. 证书链与域名/有效期/OCSP 校验",
          detail: "客户端逐级验证叶子证书 → 中间证书 → 系统根 CA，核对 SAN 域名匹配与 notBefore/notAfter；中间证书漏配是移动端报错头号元凶。",
          state: { "校验项 1": "SAN 精确/通配匹配", "校验项 2": "完整中间链", "校验项 3": "本机时钟正常", "常见报错": "unable to get local issuer" },
          cmd: "openssl s_client -showcerts -connect example.com:443 </dev/null"
        },
        {
          title: "4. CertificateVerify 防中间人冒充",
          detail: "服务端用叶子证书私钥对整个握手 Transcript 哈希签名，证明「持有该域名的私钥」，阻断中间人只抄公钥不持私钥的伪造。",
          state: { "签名对象": "握手全文哈希", "防篡改": "Transcript Hash", "私钥泄露后果": "仅影响新握手", "历史流量": "PFS 不可解密" },
          cmd: "# 历史抓包即使多年后私钥泄露也无法回溯解密"
        },
        {
          title: "5. Finished 切换应用层 AEAD 加密",
          detail: "双方核对 MAC 后切入 AES-256-GCM 或 ChaCha20-Poly1305，正式收发 HTTP；0-RTT Early Data 虽快但有重放风险，禁用于非幂等写请求。",
          state: { "加密模式": "AEAD (加密+认证)", "总耗时": "1-RTT", "0-RTT 警告": "仅限幂等 GET", "防护": "防重放 Anti-Replay" },
          cmd: "curl -sI --tlsv1.3 -w 'tls=%{time_appconnect}s\\n' https://example.com -o /dev/null"
        }
      ]
    },
    {
      id: "st-auth",
      title: "OAuth 2.0 + PKCE 与 Passkey 防钓鱼链路",
      tag: "身份认证",
      desc: "看懂为何移动端必须加 PKCE，以及 Passkey(WebAuthn) 如何从密码学层面免疫假冒钓鱼网站。",
      steps: [
        {
          title: "1. PKCE 生成随机 verifier 与 SHA-256 challenge",
          detail: "客户端发起授权前本地生成高熵随机串 code_verifier，仅把摘要 code_challenge 发给授权服务器，避免授权码中途被其他 App 劫持。",
          state: { "code_verifier": "留存客户端内存", "code_challenge": "BASE64URL(SHA256)", "适用端": "iOS/SPA/桌面", "淘汰方案": "Implicit 模式" },
          cmd: "challenge = base64url(sha256(verifier))"
        },
        {
          title: "2. 系统浏览器授权 + state 防 CSRF",
          detail: "使用系统安全浏览器页(ASWebAuthenticationSession)并携带随机 state，授权完成后带着短期一次性 code 跳回已精确注册的 redirect_uri。",
          state: { "state 校验": "防授权 CSRF", "redirect_uri": "严格全字匹配", "授权码有效期": "≤ 60s 一次性", "防点击劫持": "禁内嵌 WebView" },
          cmd: "# 严禁通配符 redirect_uri 以免 Open Redirect 偷 code"
        },
        {
          title: "3. 后端换 Token 时验证 verifier",
          detail: "客户端提交 code + 明文 code_verifier，授权服务器重算哈希核对一致才签发 Access Token，哪怕恶意进程截获了 code 也无法兑现。",
          state: { "校验公式": "SHA256(v) == challenge", "Access Token": "短周期 (15m)", "Refresh Token": "旋转复用检测", "存储": "iOS Keychain" },
          cmd: "POST /oauth/token (code + code_verifier)"
        },
        {
          title: "4. Passkey 注册：硬件安全域生成公私钥对",
          detail: "WebAuthn 在设备 Secure Enclave/TPM 内为该网站域名(RP ID)生成唯一非对称密钥对，私钥永不离机，服务端数据库只存公钥。",
          state: { "私钥位置": "安全芯片/Keychain", "服务端泄露": "仅公钥无口令", "绑定域名": "rp.id", "用户核验": "Face ID / Touch ID" },
          cmd: "navigator.credentials.create({ publicKey })"
        },
        {
          title: "5. Passkey 登录：浏览器强绑 Origin 免疫钓鱼",
          detail: "登录时浏览器把真实页面 Origin 写进 clientDataJSON 让硬件签名。钓鱼站 fake-bank.com 即使抄来界面，签出的 origin 也不匹配真实域名，认证必然失败。",
          state: { "签名载荷": "challenge + origin", "钓鱼站结果": "rp.id/origin 失配", "撞库免疫": "每站独立密钥", "离线防爆破": "本地生物核验" },
          cmd: "navigator.credentials.get({ publicKey })"
        }
      ]
    },
    {
      id: "st-ssrf-sqli",
      title: "SSRF(DNS 重绑定) 与参数化防 SQL 注入",
      tag: "应用安全",
      desc: "两条铁律的物理演示：别信两次 DNS 解析，别把用户数据拼进 SQL 语法树。",
      steps: [
        {
          title: "1. SSRF 攻击输入：看起来正常的域名",
          detail: "用户输入 https://evil.example/a.png。应用若先查 DNS 校验它指向公网 IP 203.0.113.5，校验器放行。",
          state: { "第 1 次解析": "203.0.113.5(公网)", "TTL": "0 秒", "校验器结论": "通过(危险 TOCTOU)", "风险等级": "高危" },
          cmd: "# 典型 Check-Then-Use (TOCTOU) 时间差漏洞"
        },
        {
          title: "2. 真正 connect() 瞬间切回内网元数据 IP",
          detail: "毫秒级后 HTTP 客户端发起二次 DNS 查询，恶意权威 DNS 返回 169.254.169.254，请求直接打进本机元数据端点读取临时 IAM 凭证。",
          state: { "第 2 次解析": "169.254.169.254", "绕过方式": "DNS Rebinding/302", "后果": "内网探测/凭证失窃", "云侧兜底": "强制 IMDSv2" },
          cmd: "# 安全做法：只解析一次 -> 校验段位 -> 固定 IP 直连 + 设 Host"
        },
        {
          title: "3. 完整防 SSRF 网关边界",
          detail: "禁用非 http/https 协议(阻断 file://, gopher://)；拒绝私网/回环/链路本地/IPv6 映射(::ffff:127.0.0.1)；禁自动跟随重定向或逐跳重检。",
          state: { "协议白名单": "仅 https/http", "IP 拦截": "私网/回环/元数据", "重定向策略": "逐跳校验 IP", "超时/体积": "严格硬上限" },
          cmd: "ipaddress.ip_address(ip).is_global  # 严判公网可路由"
        },
        {
          title: "4. SQL 拼接为何被 ' OR '1'='1 夺舍",
          detail: "字符串拼接把数据直接混入词法/语法分析阶段，引号闭合原字面量后，OR 节点改变了整棵 AST 抽象语法树的逻辑结构。",
          state: { "危险形态": "代码 + 数据混拼", "AST 节点": "被改写为永真条件", "后果": "越权/拖库/写盘", "WAF 局限": "易被编码绕过" },
          cmd: "-- 反例：SELECT * FROM users WHERE name = '' OR '1'='1'"
        },
        {
          title: "5. 参数化查询锁定 AST 结构边界",
          detail: "Prepared Statement 先把 SQL 模板编译为固定 AST，随后通过二进制协议单独传递参数值。无论参数里包含多少引号与关键字，永远只能作标量值。",
          state: { "模板编译": "AST 永久锁定", "参数通道": "独立值绑定", "动态表/列名": "仅限硬编码白名单", "免疫度": "根治注入" },
          cmd: "cur.execute('SELECT id FROM users WHERE name = %s', (name,))"
        }
      ]
    },
    {
      id: "st-storage",
      title: "B+Tree 页分裂 vs LSM-Tree 写放大",
      tag: "存储引擎",
      desc: "看懂 MySQL InnoDB 为什么偏好有序自增主键，而 RocksDB/Cassandra 为何能吃下极致随机写入。",
      steps: [
        {
          title: "1. B+Tree：数据就地按主键有序存进 16KB 页",
          detail: "InnoDB 叶子页按主键双向串联，范围扫描极快；但非顺序主键(如随机 UUIDv4)会把新行插进随机历史页。",
          state: { "引擎代表": "InnoDB / PG", "页大小": "16 KB", "读放大": "低 (3-4 层直达)", "随机写友好": "差" },
          cmd: "-- 推荐趋势递增主键(如 UUIDv7 / 雪花 / BIGSERIAL)"
        },
        {
          title: "2. B+Tree 随机插入触发页分裂与碎片",
          detail: "目标页写满后必须劈成两半并迁走一半记录，引发额外随机 16KB 刷盘、空间填充率跌至约 50% 及 Buffer Pool 命中率下滑。",
          state: { "触发条件": "随机插入满页", "写放大": "单行改整页", "页填充率": "约 50%-70%", "范围读": "依旧优秀" },
          cmd: "SHOW ENGINE INNODB STATUS\\G  # 关注 pages split/dirty"
        },
        {
          title: "3. LSM-Tree：全部写转化为追加写(WAL+MemTable)",
          detail: "RocksDB/LevelDB 写入时先顺序追加磁盘 WAL 防丢，再写内存有序跳表(MemTable)，零随机寻道，写吞吐比随机 B+Tree 高一个数量级。",
          state: { "引擎代表": "RocksDB / Pebble", "前台写路径": "顺序追加", "内存结构": "MemTable 跳表", "前台延迟": "极低" },
          cmd: "Write -> Append WAL -> Insert MemTable -> OK"
        },
        {
          title: "4. Flush 落盘为不可变 SSTable + 布隆过滤器",
          detail: "MemTable 写满冻结刷成 L0 有序不可变文件(SSTable)，读请求可能要依次查 MemTable + 多层 SSTable，因此配 Bloom Filter 快速跳过不含目标 Key 的文件。",
          state: { "文件特征": "Immutable SSTable", "点查加速": "Bloom Filter", "读放大": "高于 B+Tree", "空间": "高压缩率" },
          cmd: "# 典型权衡：LSM 牺牲一点读放大，换取极致顺序写与压缩率"
        },
        {
          title: "5. 后台 Compaction 合并与写放大控制",
          detail: "后台线程定期归并重叠 SSTable、物理清除过期/Tombstone 删除标记，同时也会带来额外磁盘重写(Write Amplification)并抢占前台 IO 带宽。",
          state: { "删除语义": "先写 Tombstone", "合并成本": "CPU + 磁盘带宽", "调优关键": "限速防抖动", "适用场景": "时序/日志/写密集" },
          cmd: "# 选型口诀：读重范围强选 B+Tree；写重高压缩选 LSM"
        }
      ]
    },
    {
      id: "st-mvcc-raft",
      title: "MVCC 快照读与 Raft 多数派共识",
      tag: "事务与共识",
      desc: "一边看清单机无锁快照读的版本链，一边看懂多机集群如何在宕机与分区下稳守唯一真相。",
      steps: [
        {
          title: "1. MVCC 行隐藏列与 Undo 版本链",
          detail: "每行记录隐含 trx_id 与 roll_pointer，每次修改不覆盖旧值而是把历史镜像串入 Undo Log。读不阻塞写，写不阻塞读。",
          state: { "读方式": "快照读(无锁)", "写方式": "当前读(加锁)", "历史保留": "Undo 版本链", "隐患": "长事务拖爆 Purge" },
          cmd: "-- 线上切忌在事务里穿插外部 HTTP 调用导致长事务堆积"
        },
        {
          title: "2. ReadView 决定你能看见哪一帧",
          detail: "事务启动/语句执行时拍照记录活跃事务 ID 集合(ReadView)。RC 每次 SELECT 生成新 ReadView；RR 复用首次快照，读到一致性历史切片。",
          state: { "RC": "每语句新快照", "RR": "整事务同快照", "写偏斜风险": "SI/RR 仍存在", "强一致解": "FOR UPDATE / SSI" },
          cmd: "SELECT @@transaction_isolation;"
        },
        {
          title: "3. Raft Term(任期)与心跳维持权威",
          detail: "集群节点处 Follower/Candidate/Leader 三态。Leader 周期发心跳压制选举；一旦网络抖动超时，Follower 自增 Term 发起拉票。",
          state: { "角色": "Follower→Candidate", "逻辑时钟": "单调递增 Term", "典型节点数": "3 或 5", "容错": "(N-1)/2 宕机" },
          cmd: "# 3 节点容 1 宕机；5 节点容 2 宕机"
        },
        {
          title: "4. Quorum 法定人数选主与日志复制",
          detail: "必须拿到 ≥ floor(N/2)+1 票才能当选 Leader。写请求先写 Leader 本地日志并并行发给 Follower，只要多数派落盘确认即 Commit 并返回成功。",
          state: { "法定人数": "Q = floor(N/2)+1", "交集铁律": "任意两 Q 必重叠", "旧日志保护": "只允许最新者当选", "防脑裂": "孤立少数无法提交" },
          cmd: "Commit when acked_nodes >= (N // 2) + 1"
        },
        {
          title: "5. 网络分区恢复：高 Term 压制旧主",
          detail: "分区愈合瞬间，孤立旧主看到新 Leader 更高 Term 会立刻自降为 Follower 并回滚未提交日志，确保历史账本绝不分叉。",
          state: { "裁决规则": "高 Term 胜出", "旧主动作": "立刻退位回滚", "外部资源锁": "附带 fencing token", "最终属性": "线性一致" },
          cmd: "# Raft 一句话：任期编号 + 多数派重叠 + 未提交可覆盖"
        }
      ]
    }
  ],

  LANG_DIMENSIONS: [
    "内存与所有权",
    "并发与异步原语",
    "错误处理哲学",
    "空值与类型安全",
    "确定性资源释放",
    "多态与抽象机制",
    "核心可见/不可变关键字",
    "线上高频血泪坑"
  ],

  LANGS: ["C", "Rust", "Go", "Python", "Swift", "SQL"],

  LANG_SLICES: {
    C: [
      { title: "手动 malloc / free + 裸指针", note: "零运行时开销、100% 掌控布局；但越界、悬垂、双重释放全由人脑承担。", code: "char *p = malloc(64);\nif (!p) return -1;\nfree(p); p = NULL;" },
      { title: "POSIX pthread / 原子操作", note: "贴近内核线程与 futex；无内置协程调度器，需自行防死锁与数据竞争。", code: "pthread_mutex_lock(&mu);\nshared_cnt++;\npthread_mutex_unlock(&mu);" },
      { title: "返回码(-1) + errno", note: "无异常栈展开，控制流透明；但调用方极易忘记检查返回值导致静默带病运行。", code: "if (read(fd, buf, n) < 0) {\n  perror(\"read\"); return -1;\n}" },
      { title: "NULL 指针与隐式整型转换", note: "无内建 Option，有符号/无符号混算常引爆溢出与安全漏洞。", code: "size_t len = (n > 0) ? (size_t)n : 0;" },
      { title: "goto cleanup 集中释放", note: "无 RAII/析构函数，内核与经典 C 项目普遍用单出口标签统一 free/close。", code: "if (err) goto cleanup;\ncleanup:\n  if (fd >= 0) close(fd); return rc;" },
      { title: "函数指针表(vtable 手搓)", note: "类似 Linux file_operations 结构体塞满回调指针实现接口多态。", code: "struct ops { int (*open)(void*); };" },
      { title: "const / static / restrict / volatile", note: "static 限文件作用域或延长寿命；restrict 许诺指针无别名；volatile 禁寄存器缓存(非线程同步!)。", code: "static const int MAX = 16;\nvoid f(int *restrict dst, const int *src);" },
      { title: "把 volatile 当原子锁 & 忘记 NUL 结尾", note: "volatile 不能防 CPU 乱序或保证 RMW 原子；strncpy 满长时不补 '\\0' 极易越界读。", code: "// 并发请用 <stdatomic.h> _Atomic" }
    ],
    Rust: [
      { title: "编译期所有权 + 借用检查", note: "值默认 Move；同一时刻只允许「一个可变借用」或「多个不可变借用」，零 GC 消灭数据竞争与悬垂。", code: "let s = String::from(\"hi\");\nlet r = &s; // 不可变借用" },
      { title: "Send/Sync 编译期免疫竞争 + async/Tokio", note: "无畏并发：跨线程传递类型必须满足 Send/Sync，异步任务编译成零开销状态机。", code: "let h = tokio::spawn(async move { work().await });" },
      { title: "Result<T, E> + ? 早期传播", note: "错误即类型，强制穷举处理；库用 thiserror，应用用 anyhow，禁止悄悄忽略。", code: "let data = std::fs::read_to_string(p)?;" },
      { title: "彻底没有 null，只有 Option<T>", note: "必须 match 或 unwrap_or 显式解包，把十亿美元空指针异常拦死在编译期。", code: "let port = cfg.port.unwrap_or(8080);" },
      { title: "Drop trait 作用域自动 RAII", note: "离开花括号即确定性释放内存、文件句柄、互斥锁守卫，无需手动 finally。", code: "{ let _g = mu.lock().unwrap(); } // 自动解锁" },
      { title: "Trait 静分发(泛型) / 动分发(dyn)", note: "impl Trait 编译期单态化零虚表开销；Box<dyn Trait> 提供运行时插件多态。", code: "fn run(x: &impl Read) -> io::Result<()> { ... }" },
      { title: "let / mut / pub(crate) / ref / move", note: "变量默认不可变(let)，可变必须显式 mut；可见性精细到 crate/super。", code: "pub(crate) fn parse(mut buf: &[u8]) -> Option<u8>" },
      { title: "持有 MutexGuard 跨越 .await 死锁", note: "同步 std::sync::Mutex 锁守卫若活过 await 点会阻塞调度线程并可能引发死锁，且异步 futures 可能被随时 cancel。", code: "// 锁内只拷数据，尽快 drop(guard) 再 await" }
    ],
    Go: [
      { title: "并发低延迟 GC + 逃逸分析", note: "编译期尽量放栈上，逃逸变量交三色标记 GC（亚毫秒停顿），心智极轻。", code: "buf := make([]byte, 0, 1024)" },
      { title: "Goroutine + Channel + Context 取消树", note: "M:N 调度器轻松起十万协程；用 context.Context 贯穿超时与取消传播。", code: "go func(ctx context.Context) { ... }(ctx)" },
      { title: "显式多返回值 (val, err)", note: "错误是普通一等公民值，fmt.Errorf(\"%w\") 包装错误链，用 errors.Is/As 判定。", code: "if err != nil {\n  return fmt.Errorf(\"load: %w\", err)\n}" },
      { title: "强静态类型 + 零值可用 + nil 接口陷阱", note: "无隐式数值转换；但具体类型 nil 装入 interface 后 `err != nil` 会变成 true！", code: "var e *MyErr = nil\nvar err error = e // err != nil 为真!" },
      { title: "defer 按函数退出 LIFO 释放", note: "资源获取紧接 defer Close() 极易审阅；切忌在 for 大循环里无脑 defer 堆积。", code: "f, err := os.Open(p)\nif err != nil { return err }\ndefer f.Close()" },
      { title: "隐式鸭子接口 interface", note: "实现者无需显式声明 implements，保持「小接口(1-2 方法) + 调用方定义」。", code: "type Reader interface {\n  Read(p []byte) (int, error)\n}" },
      { title: "首字母大小写定导出 + := / chan / select", note: "大写即公开导出，小写包内私有；没有 const 不可变切片/映射。", code: "select {\ncase v := <-ch: use(v)\ncase <-ctx.Done(): return\n}" },
      { title: "Goroutine 泄漏与忘记关 resp.Body", note: "发送往无人读取的 channel 或缺 context 超时会导致协程永驻内存；HTTP 非 200 也必须 Close Body。", code: "defer resp.Body.Close()" }
    ],
    Python: [
      { title: "引用计数 + 分代循环 GC", note: "对象引用归零立即销毁；一切皆 PyObject（内存密度低，高性能重活下沉 C/NumPy/Rust 扩展）。", code: "import sys; sys.getrefcount(obj)" },
      { title: "GIL(经典) / 3.13+ 可选自由线程 + asyncio", note: "CPU 密集受限多进程 multiprocessing，IO 密集用 asyncio 事件循环。", code: "res = await asyncio.gather(f1(), f2())" },
      { title: "EAFP 异常流 (try/except)", note: "鼓励先尝试再捕获具体异常（绝不裸 except: 吞 KeyboardInterrupt 与 Bug）。", code: "try:\n  v = d[k]\nexcept KeyError:\n  v = default" },
      { title: "动态强类型 + 类型注解(mypy/pyright)", note: "运行时不强校验注解；现代工程靠 Pydantic/dataclass + 静态检查补齐契约。", code: "def get(k: str) -> int | None: ..." },
      { title: "with 上下文管理器 (__enter__/__exit__)", note: "文件、锁、数据库事务均应托管给 with 确保异常也必定释放。", code: "with open(path, 'r', encoding='utf-8') as f:\n  text = f.read()" },
      { title: "鸭子类型 + Protocol 结构化子类型", note: "无需强继承，只要具备约定方法签名即可通过静态类型检查。", code: "class Closable(Protocol):\n  def close(self) -> None: ..." },
      { title: "self / _private / __mangle / Final / @dataclass", note: "私有仅靠单下划线约定；无真运行时常量；mutable default arg 是经典坑。", code: "from typing import Final\nTIMEOUT: Final = 10" },
      { title: "可变默认参数 `def f(x=[])` 与闭包晚绑定", note: "默认列表在函数定义时只创建一次被所有调用共享；循环 lambda 捕获变量须用默认参数定格。", code: "def f(items: list[str] | None = None):\n  items = [] if items is None else items" }
    ],
    Swift: [
      { title: "ARC 自动引用计数 + 值语义 CoW", note: "class 用 ARC 无 GC 停顿；struct/Array/Dict 是写时复制(CoW)值类型，默认无共享可变状态。", code: "final class Svc { weak var delegate: D? }" },
      { title: "Swift Concurrency (async/await + actor)", note: "actor 编译期串行化可变状态，Sendable 在编译期阻断跨并发域数据竞争。", code: "actor Counter {\n  var n = 0\n  func inc() { n += 1 }\n}" },
      { title: "typed throws / do-catch / Result", note: "函数签名显式标 throws 强制调用方 try 处理，拒绝异常隐式穿透。", code: "let data = try Data(contentsOf: url)" },
      { title: "一等 Optional (T?) + guard let", note: "严禁无故 `!` 强制解包；用 guard let 早期退出保持主路径平直。", code: "guard let url = URL(string: s) else { return }" },
      { title: "defer + deinit 确定性收尾", note: "类引用归零立刻触发 deinit；函数内 defer 处理临时句柄/锁释放。", code: "lock.lock()\ndefer { lock.unlock() }" },
      { title: "面向协议编程 (Protocol + Extension)", note: "值类型 struct 也可遵循协议获得默认实现，兼顾组合灵活性与静态派发。", code: "protocol Cacheable { var key: String { get } }" },
      { title: "let / var / private / fileprivate / final / nonisolated", note: "默认 internal 模块可见；class 加 final 消除虚派发并提升性能。", code: "private let store = UserDefaults.standard" },
      { title: "闭包强捕获 self 循环引用 & @MainActor 阻塞", note: "异步闭包里忘记 `[weak self]` 导致 VC 永不释放；在 MainActor 上做同步 IO/解码会瞬间掉帧。", code: "Task { [weak self] in await self?.load() }" }
    ],
    SQL: [
      { title: "声明式执行计划 + 内存工作区(work_mem)", note: "不手动管内存，但 Sort/Hash Join 超出 work_mem 会溢写磁盘 temp 文件导致百倍减速。", code: "EXPLAIN (ANALYZE, BUFFERS) SELECT ...;" },
      { title: "MVCC + 行锁/间隙锁/意向锁", note: "靠并发事务与索引范围控制吞吐；大批量 UPDATE/DELETE 不分批会锁表与积压复制延迟。", code: "SELECT id FROM t WHERE st=0 LIMIT 100 FOR UPDATE SKIP LOCKED;" },
      { title: "事务原子回滚 + 约束违例报错", note: "靠 PK/UNIQUE/CHECK/FK 守住数据不变量，而非只在应用层先查后插。", code: "INSERT INTO ledger(k,v) VALUES(?,?) ON CONFLICT(k) DO NOTHING;" },
      { title: "三值逻辑 (TRUE / FALSE / NULL)", note: "NULL ≠ NULL！任何与 NULL 的 `=`, `!=`, `NOT IN` 都返回 UNKNOWN，极易悄悄吃掉整批结果。", code: "-- 安全空值比较\nWHERE a IS DISTINCT FROM b  -- 或 <=> (MySQL)" },
      { title: "事务边界 / SAVEPOINT 确定回滚", note: "DDL 在部分引擎会隐式提交事务；异常必须确保 ROLLBACK 防连接池复用脏事务。", code: "BEGIN; ... SAVEPOINT s1; ... ROLLBACK TO s1; COMMIT;" },
      { title: "CTE / 窗口函数 / 视图抽象", note: "窗口函数在不折叠行的前提下完成分组排名、累计与滞后差分，告别丑陋自连接。", code: "ROW_NUMBER() OVER (PARTITION BY acct ORDER BY dt DESC)" },
      { title: "COALESCE / EXISTS / HAVING / PARTITION BY", note: "WHERE 过滤行在分组前，HAVING 过滤组在聚合后；大表存在性判定优先 EXISTS 替代易受 NULL 坑的 NOT IN。", code: "SELECT k, COUNT(*) FROM t GROUP BY k HAVING COUNT(*) > 1;" },
      { title: "对索引列套函数 & `NOT IN (含 NULL 子查询)`", note: "`WHERE DATE(ts) = '2026-01-01'` 索引失效变全表扫；`NOT IN` 子查询只要冒出 1 个 NULL 整个结果瞬间变 0 行！", code: "-- 改半开区间\nWHERE ts >= '2026-01-01' AND ts < '2026-01-02'" }
    ]
  },

  EMERGENCY_PLAYBOOKS: [
    { id: "ep-1", area: "CPU/负载", title: "30 秒定位 CPU 飙高进程与热点线程", cmd: "uptime; pidstat -u 1 3\ntop -H -p <pid>   # 记录热点线程十进制 TID\nprintf '%x\\n' <tid> # 转十六进制查堆栈" },
    { id: "ep-2", area: "内存/OOM", title: "判断是 RSS 泄漏还是 Page Cache 撑满", cmd: "free -h; vmstat 1 3\ndmesg -T | grep -iE 'oom|killed process' | tail -n 10\ncat /sys/fs/cgroup/memory.stat | head -n 15" },
    { id: "ep-3", area: "磁盘/IO", title: "df 与 du 对不上 / IO wait 飙升", cmd: "df -h; df -ih\nlsof +L1 2>/dev/null | head -n 15\niostat -xz 1 3" },
    { id: "ep-4", area: "网络/队列", title: "查监听端口、排队溢出与连接态分布", cmd: "ss -lntp\nss -s\nnstat -az | grep -E 'TcpExtListenOverflows|TcpExtListenDrops|RetransSegs'" },
    { id: "ep-5", area: "抓包/TLS", title: "抓 RST / 检查公网真实证书链与耗时", cmd: "tcpdump -ni any 'host <ip> and tcp[tcpflags] & tcp-rst != 0' -c 20\necho | openssl s_client -servername <host> -connect <host>:443 2>/dev/null | openssl x509 -noout -dates" },
    { id: "ep-6", area: "DNS/连通", title: "绕过缓存对比权威 DNS 与分阶段耗时", cmd: "dig +trace <domain> @1.1.1.1\ncurl -s -o /dev/null -w 'dns=%{time_namelookup} conn=%{time_connect} tls=%{time_appconnect} ttfb=%{time_starttransfer}\\n' https://<domain>" },
    { id: "ep-7", area: "安全巡检", title: "排查可疑外联、持久化定时与新增 SUID", cmd: "ss -tpn state established\ncrontab -l; ls -la /etc/cron.*\nfind /usr/local/bin /tmp -perm -4000 2>/dev/null" },
    { id: "ep-8", area: "数据库", title: "定位阻塞锁、长事务与执行计划", cmd: "-- PG: SELECT pid,state,now()-query_start,query FROM pg_stat_activity WHERE state<>'idle' ORDER BY 3 DESC;\n-- MySQL: SHOW FULL PROCESSLIST; EXPLAIN ANALYZE <sql>;" }
  ]
};
