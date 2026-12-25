# xray-lite-panel

一个面向个人 / 小圈子使用的 **轻量级 Xray 管理面板**：一个 Go 单二进制、一个 Docker 镜像，内置在 `teddysun/xray:latest` 之上。

没有广告、没有用不到的功能，只做几件事：

- 单管理员登录（bcrypt + HMAC 签名 Session Cookie，登录失败限速）
- 客户端管理：添加 / 启用 / 停用 / 删除；按 **到期时间** 与 **流量上限** 自动下线，也可以在网页上一键停用让订阅立即失效
- 订阅分发统一通过「订阅」页的聚合订阅链接完成（`/sub/<token>` 单客户端接口保留兼容，面板客户端页不再展示单独的订阅链接 / 二维码）；默认输出 v2rayN 兼容的 base64，加 `?format=clash` 输出完整 Clash Meta YAML（含 `proxies`、`proxy-groups` 与 `rules`，FlClash / Clash Plus 等客户端可直接识别全部线路；REALITY 节点带 `support-x25519mlkem768: true`，适配 Xray 26.9.9+ 强制要求的 X25519MLKEM768）；订阅响应带 `Content-Disposition`（含 RFC 5987 `filename*`），FlClash 等客户端会把配置名显示为订阅名称，`?format=json` 输出结构化 JSON；单客户端接口附带 `Subscription-Userinfo` 流量/到期头
- **客户端 / 订阅名称支持中文**：名称可包含中英文、数字、`_` `.` `-`，最长 32 个字符（会同时写入 Xray stats 的 email 与订阅节点名，不再限定纯 ASCII）
- **订阅地址前缀可自定义**：在「订阅」页顶部填写 `https://xrsub.example.com` 这类前缀（例如 Caddy/反代后的地址），所有订阅链接立即替换为该前缀
- **入站监听地址 / 对外端口分离**：每个入站可设置 `listen`（Xray 实际监听地址，默认 `0.0.0.0`）和 `public_port`（分享/订阅链接里对外公布的端口，默认等于 `port`）。配合 443 上的 SNI 分流器（如 HAProxy）时，Xray Reality 入站可监听 `127.0.0.1:9443`、`public_port` 仍为 `443`，订阅链接无需带非标端口，客户端无感
- **临时二维码 / 分享链接**：订阅卡片可弹出聚合订阅二维码（内嵌离线二维码库，不依赖外网 CDN）；二维码内是短时有效的临时链接（默认 1 分钟，可选 1/3/5/10 分钟），到期后服务端返回 410 失效，扫码链接会重定向到正式订阅地址，方便手机扫码导入又不会留下永久二维码
- **每客户流量统计**：上下行分开统计并展示（↑ 上行 / ↓ 下行 / 总量 / 上限 / 使用比例）
- **流量历史图表（主从聚合）**：首页和「流量」页聚合主控本机 + 全部从端线路，可按线路、客户端筛选查看 1 天、3 天、7 天、30 天、本月、按月（近 12 个月）的上下行柱状图与汇总表，并展示每条线路的在线状态、客户端数和当前范围 / 本月累计流量；本机历史沿用原记录，从端历史由主控在收到从端状态上报时按客户端已用流量增量累计（升级后开始累计，首次上报仅作基线）
- **订阅分组名可改**：订阅支持设置分组名（留空 = 使用订阅名称），绑定到该订阅的各线路客户端分组名统一继承订阅分组名（本地与从端同步下发，绑定后客户端侧不可单独覆盖）；订阅页顶部另可设置面板级「默认分组名」，新建订阅时「分组名称」默认填入该值（可修改），同时作为未绑定订阅客户端的默认分组（未设置时回退客户端名称）。订阅链接自动附带 `?remarks=<分组名>` 与 `#<分组名>`：v2rayN 读取查询参数，v2rayNG 剪贴板/扫码导入时读取 `#` 后面的分组备注。节点在客户端里显示的名称直接使用所属线路名称（本机线路使用「本机线路名称」设置，从端线路使用线路名称），不影响 Xray 统计用的客户端名称/email
- **线路页统一编辑**：本机主控线路与从端线路使用同一套卡片展示，仅以「主控 / 从端」标签区分；本机线路名称与线路地址（节点域名）、从端线路名称与地址都可直接在线路页点「修改」编辑，留空线路地址则回退公网 IP
- **客户端 / 订阅 / 线路排序**：客户端卡片（本机与全部从端线路）支持拖动排序及「排序」菜单（置顶 / 取消置顶、移到最前、移到最后），从端线路离线或状态冲突时暂不允许排序；线路卡片（含本机主控）与订阅卡片支持拖动排序及「排序」菜单（上移一位 / 下移一位 / 移到最前 / 移到最后）。客户端页的线路标签也可按住右侧手柄直接拖动排序，与线路页共用同一线路顺序。排序状态分别持久化在 `panel.json` 的 `sort_order`（线路顺序含 `line_sort_order`，置顶为 `pinned`），不影响 Xray 配置；旧数据升级后自动按原顺序补齐序号
- **多 VPS 主从统一管理**：一台 VPS 作为主控面板（角色 `master`），其他 VPS 作为从端（角色 `node`）通过 **出站长轮询** 连接主控的 `/node-api/`，从端不监听、也不需要映射面板端口（2053）和订阅端口（2096）；从端只需保留代理端口和 SSH。主控可在「线路」页为全新 VPS 自动生成初始 Reality 入站，也可保留已有面板的 `panel.json` 直接接入（首次上线把现有入站与客户端上报为主控基线）；新从端通过 30 分钟一次性加入令牌注册，之后用加入时签发的节点凭据认证。主控故障时从端 Xray、流量统计、配额与到期继续本地运行；恢复后若从端本地配置改过，主控会提示状态分叉，由管理员选择「以从端为准」或「以主控为准」
- **订阅与线路 / 客户端分离**：创建订阅时勾选需要包含的线路；每条线路按订阅名称查找**同名且未绑定其他订阅**的客户端，找到就直接绑定（保留原凭据、已用流量与到期），找不到就自动创建同名客户端；创建时填写的有效期 / 流量上限 / 重置周期会统一套用到订阅下每条线路的客户端（包括刚绑定的同名客户端）。编辑订阅时会按第一条线路当前客户端预填这三项，只有改动任意一项并保存才会把三项统一覆盖到全部线路客户端（`apply_limits`），不改则保持各线路现有独立配置。同名客户端已绑定其他订阅时会报冲突。每个客户端最多关联一个订阅，每条线路在一个订阅里最多一个客户端；客户端页顶部提供「全部」与各线路独立页签，可快速切换查看单条线路客户端，顶部统计、状态筛选与搜索均按当前页签生效；卡片显示关联的订阅，已绑定的客户端限制改名、切换入站、单独修改分组名与删除（分组名统一继承订阅）。删除订阅或取消勾选线路会一并删除对应客户端（离线从端记为待删除，上线后补删）。每条线路的客户端流量和到期始终独立管理；修改订阅级限额时，从端必须在线且无状态冲突，否则拒绝执行
- **聚合订阅链接**：订阅聚合链接为 `<订阅前缀>s/<token>`，面板展示 Base64（v2rayN / v2rayNG）和 `?format=clash`（Clash / Mihomo）两条链接；`?format=json` 接口仍保留兼容（结构化 `{"proxies":[...]}`），但界面已隐藏 JSON 链接。节点显示名直接使用所属线路名称（本机线路 = 本机线路名称，从端线路 = 线路名称），不再拼接客户端别名。聚合响应不写统一的 `Subscription-Userinfo`（各线路配额独立），也不会覆盖客户端原有订阅分组设置。订阅卡片上的链接默认隐藏 token（`/sub/s/` 之后显示为 `********`），点击链接右侧眼睛按钮后才显示完整链接，再次点击或刷新页面恢复隐藏；复制按钮始终复制完整链接
- **订阅临时二维码**：Base64 与 Clash 每条订阅链接右侧都有独立的临时二维码按钮，二维码内嵌对应 `format` 参数（如 `?format=clash#分组`），重定向时保留该格式参数；二维码默认 1 分钟有效（可选 1 / 3 / 5 / 10 分钟，最多 3600 秒），二维码链接 `<订阅前缀>s/q/<签名>` 过期后返回 410，不会留下永久二维码
- **备份 / 恢复 + 配置快照（适配主从）**：侧栏「备份」页提供独立入口：一键下载完整备份（`panel.json` 状态、主从线路 / 节点凭据 / 订阅 + 流量历史），上传恢复前自动校验并保留当前管理员账号、监听端口/路径、Xray 路径与当前主从身份；恢复会清空备份中的旧命令队列及节点的在线/冲突/待执行状态，避免旧命令被重放，节点重新上线后自动同步；本地订阅绑定按客户端 ID 或名称重新绑定 / 清理。修改配置/客户端前自动留最近 10 个快照，支持手动创建、**手动删除**或一键回滚（快照只含本机配置，回滚保留当前主从线路、节点凭据与主从关系，并保留现有客户端已用流量计数）
- **配额快捷操作**：客户端支持一键清零已用流量、续期 7 / 30 天、设置每 30 天或自然月自动重置已用流量；重置只清当前周期计数，保留历史流量图表
- **订阅级凭据一键重置**：订阅卡片「重置订阅与 UUID」会重新生成聚合订阅地址，并同时重置所有关联线路客户端的 UUID（本地客户端重载 Xray，从端通过命令下发并重载；要求从端在线且无冲突），旧订阅链接与所有已导入配置立即失效；各线路客户端的已用流量、配额、到期时间与启用状态保持不变。未绑定订阅的本地客户端仍保留单客户端重置接口
- **实时速率**：首页显示当前总上行 / 下行速率（每 20 秒按 StatsService 增量计算）
- **Xray 配置页（支持主控 / 从端）**：页面顶部可选择配置目标（本机主控或任一从端线路）；读取和保存从端配置通过出站长轮询下发 `get_config` / `set_global_config` / `set_inbounds` 命令，从端校验并重载失败会自动回滚，主控等待结果超时会提示命令可能稍后生效。可直接编辑 `log / dns / routing / outbounds` 全局 JSON 段，以及入站定义 JSON（Reality 参数、sockopt、端口、share 分享参数等）；保存前自动 `xray -test` 校验，入站修改会拒绝删除仍被客户端引用的入站，并检查端口冲突与保留端口
- 生成 Xray `config.json` → `xray -test` 校验 → 重启子进程（约 0.3–0.5 秒）；校验失败不会破坏现有配置
- 通过 Xray 官方 **StatsService gRPC**（`127.0.0.1:62789`，纯 protobuf 手工编解码，不依赖 xray-core Go 模块）统计每个客户端的上下行流量
- **日志页（支持从端）**：可切换日志来源（本机主控或任一从端线路）与显示行数（100 / 200 / 500 行），并可按全部 / 警告 / 错误筛选；本机与从端 Xray 内存缓冲均保留最近 500 行，从端日志通过长轮询命令 `get_logs` 实时拉取并显示抓取时间、缓冲行数与 Xray 状态
- 显示 Xray 运行状态、版本、PID、运行时长与最近 200 行日志，可手动重启
- 待办见 [`TODO.md`](TODO.md)（例如飞书机器人事件通知）

## 架构

```
┌──────────────────────────── 容器（host 网络） ────────────────────────────┐
│  ENTRYPOINT: /app/panel（PID 1）                                          │
│    ├─ 2053 管理面板 HTTP（/<安全码>/，首次启动自动生成并写入容器日志）       │
│    ├─ 2096 订阅 HTTP（/sub/<token>）                                      │
│    ├─ 每 20s 轮询 StatsService 统计流量；到期/超额时自动重建配置并重载       │
│    └─ 子进程: /usr/bin/xray -config /etc/xray/config.json                 │
│                    ▲ StatsService 127.0.0.1:62789 (tunnel inbound)       │
└───────────────────────────────────────────────────────────────────────────┘
挂载卷 /srv/docker_data/xray  →  /etc/xray
  ├─ panel.json     面板状态（管理员、入站模板、客户端、已用流量）
  ├─ traffic_history.json  流量历史（小时/日/月分桶）
  ├─ config.json    由面板自动生成的 Xray 配置
  ├─ snapshots/     最近 10 个配置快照（修改配置/客户端前自动生成）
  └─ config.json.new / *.bak
```

### 角色与网络

- `standalone`（默认）：独立面板，同时启动面板 HTTP（2053）、订阅 HTTP（2096）、流量统计和 Xray。
- `master`：主控面板，功能与独立面板相同，并额外通过 `/node-api/*` 管理从端；本机线路直接在主控 state 中管理，不需要从端 agent。主控默认就是原独立面板状态，无需切换角色。
- `node`：从端，只启动 Xray、流量统计和出站长轮询 agent，**不监听面板与订阅端口**；通过 `ROLE=node` / `MASTER_URL` / `NODE_JOIN_TOKEN` 环境变量加入主控。从端不保存 join token，只持久化主控签发的 `node_id` / `node_secret` 与 `role=node`，因此之后重启不会退回独立面板。

### 为什么这样设计

- **基于 `teddysun/xray:latest`**：镜像里的 Xray 与上游完全一致，面板只负责拉起并守护子进程。
- **CI 检测上游 digest**：GitHub Actions 每天检查 `teddysun/xray:latest` 的 digest 与已发布镜像的 label `org.xray-lite-panel.base-digest` 是否一致，变了（或代码有 push / 手动触发）才重新构建并推送镜像。这样 watchtower 每天检查时不会因为镜像无意义地重建容器；上游一更新，第二天凌晨 watchtower 就会自动把容器换成新 Xray。
- **状态与代码分离**：私钥、UUID 等敏感参数只存在于服务器上的 `panel.json`，仓库里没有任何私人配置。

## 镜像与自动更新

- 镜像地址：`ghcr.io/hongdou9022/xray-lite-panel:latest`（首次推送后需在 GitHub Package 设置里改为 Public，或让服务器 `docker login ghcr.io`）
- 工作流：[`.github/workflows/build.yml`](.github/workflows/build.yml)
  - 触发：`push main`、每日定时 `23 3 * * *`（UTC）、`workflow_dispatch`
  - 定时任务逻辑：`UPSTREAM digest != 已发布镜像 label` 才构建，否则跳过
  - 构建时写入 label：`org.xray-lite-panel.base-digest=<teddysun/xray:latest digest>`
- 服务器上的 watchtower 默认会定时检查所有容器，发现 `ghcr.io/hongdou9022/xray-lite-panel:latest` 有新 digest 即自动重建容器；`panel.json` 在挂载卷里，状态不丢。

## 部署

`docker-compose.yml`（示例见 [`docker-compose.example.yml`](docker-compose.example.yml)）：

```yaml
services:
  xray:
    image: ghcr.io/hongdou9022/xray-lite-panel:latest
    container_name: xray
    restart: unless-stopped
    network_mode: host
    volumes:
      - /srv/docker_data/xray:/etc/xray
```

### 首次启动前：准备 `panel.json`

面板启动时读取 `/etc/xray/panel.json`（可用 `-state` 或 `PANEL_STATE` 覆盖）。需要先生成管理员密码哈希：

```bash
docker run --rm --entrypoint /app/panel ghcr.io/hongdou9022/xray-lite-panel:latest -hash-password '你的面板密码'
```

然后写入 `panel.json`（`/srv/docker_data/xray/panel.json`，权限 `600`）：

```jsonc
{
  "version": 1,
  "settings": {
    "admin_user": "admin",
    "admin_pass_hash": "$2a$10$....",          // 上面的 -hash-password 输出
    "session_secret": "<64位随机hex>",           // 可随意随机：openssl rand -hex 32
    "panel_listen": ":2053",
    "panel_base_path": "",                      // 面板 URL 前缀；留空则首次启动自动生成随机安全码（也可自定义 /yourpath）
    "sub_listen": ":2096",
    "sub_path": "/sub/",
    "public_host": "你的服务器IP或域名",
    "xray_bin": "/usr/bin/xray",
    "xray_config": "/etc/xray/config.json",
    "api_port": 62789
  },
  "inbounds": [
    {
      "key": "reality",
      "name": "VLESS-Reality-443",
      "protocol": "vless",
      "listen": "127.0.0.1",                      // 可选，Xray 监听地址，默认 0.0.0.0
      "port": 9443,                                // Xray 实际监听端口
      "public_port": 443,                          // 可选，订阅/分享链接里的对外端口，默认=port
      "enable": true,
      "settings": { "decryption": "none" },
      "stream_settings": {
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
          "show": false,
          "dest": "www.oracle.com:443",
          "xver": 0,
          "serverNames": ["www.oracle.com"],
          "privateKey": "<你的Reality私钥>",
          "shortIds": ["<shortId>"]
        }
      },
      "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true },
      "share": {
        "sni": "www.oracle.com",
        "public_key": "<Reality公钥>",
        "short_id": "<shortId>",
        "spider_x": "/",
        "fingerprint": "chrome",
        "flow": "xtls-rprx-vision"
      }
    }
  ],
  "clients": [
    {
      "id": "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx",  // UUID（vless/vmess 的 id）
      "name": "me",                                    // 唯一，也是 Xray email / 流量统计 key，仅字母数字 _ . -
      "inbound": "reality",
      "token": "<订阅token，随机hex>",
      "enable": true,
      "expire_at": 0,                                  // unix 秒，0=永久
      "quota_bytes": 0,                                // 0=不限
      "used_up": 0,
      "used_down": 0,
      "raw_up": 0,
      "raw_down": 0,
      "created_at": 1766400000
    }
  ]
}
```

启动后查看容器日志获取安全码：

```bash
docker logs xray 2>&1 | grep -E '面板安全码|PANEL_SECURITY_CODE'
```

日志会打印：

```text
已自动生成面板安全码: <16位随机串>
PANEL_SECURITY_CODE=<16位随机串>
面板访问路径: /<16位随机串>/
```

然后访问 `http://<public_host>:2053/<安全码>/` 登录面板。

- 只有全新安装（`panel_base_path` 为空）时才会自动生成随机安全码并保存到 `panel.json`；已有安装的自定义路径在升级、重建容器或重启时都会保持不变。
- 登录面板后可在右侧导航的「设置」页签里修改安全码和登录密码；修改安全码会立即切换路由（无需重启容器）、轮换 Session 密钥并让旧的登录会话失效，当前浏览器会自动跳转到新地址。
- 客户端 `status` 计算顺序：`disabled`（手动停用）→ `expired`（到期）→ `quota`（超额）→ `active`。只有 `active` 的客户端会写进 Xray 配置并出现在订阅里；订阅对非 active 返回 `403`，客户端刷新订阅就会停用该节点。
- 修改配置/客户端后：写临时文件 → `xray -test -config` 校验 → 原子替换 `config.json` → SIGTERM 旧子进程 → 启动新子进程。校验失败会回滚内存状态并保持旧配置继续运行。

## 多 VPS 主从部署

主控默认就是独立面板。登录主控面板后进入左侧 **「线路」** 页，点击 **「新建线路」**：

1. 填写线路名称（如 `OS`）、线路地址（如 `node.example.com`，填纯域名或 IP）。
2. 二选一：
   - **新 VPS（默认勾选「自动生成初始 Reality 入站」）**：填写 Reality 入站对外端口（默认 443）和可选 SNI（留空默认 `www.oracle.com`）；主控会生成初始 Reality 入站，从端首次加入时自动写入并重载 Xray。
   - **已有面板的 VPS（取消勾选）**：不生成初始入站，从端保留自己的 `panel.json`；首次上线成功后把现有入站与客户端上报为主控基线。
3. 点击「创建并生成加入令牌」，页面会弹出从端接入说明：一次性加入令牌（30 分钟内有效，加入成功后自动作废）、主控地址（`MASTER_URL`）和可直接复制的环境变量。关闭后可在待加入线路卡片上点「查看加入方式」再次查看；令牌过期可点「重新生成令牌」。

### 新从端（全新 VPS）compose 示例

示例文件见 [`docker-compose.node.example.yml`](docker-compose.node.example.yml)：

```yaml
services:
  xray:
    image: ghcr.io/hongdou9022/xray-lite-panel:latest
    container_name: xray
    restart: unless-stopped
    network_mode: host
    environment:
      - ROLE=node
      - MASTER_URL=https://panel.example.com
      - NODE_JOIN_TOKEN=<主控页面生成的一次性加入令牌>
    volumes:
      - /srv/docker_data/xray:/etc/xray
```

- **不要映射 / 放行面板端口（2053）和订阅端口（2096）**；从端只需要 SSH 与代理端口（如 443 / 9000）对外，并能出站访问主控的 `https://<主控域名>/node-api/`。
- 数据目录 `/srv/docker_data/xray` 可以是空目录，启动时自动创建空的从端 state 并保存；不需要事先准备 `panel.json`，也不需要从端面板账号密码。
- 加入成功后，主控「线路」页会显示在线状态、Xray 版本、入站与客户端；之后在「订阅」页勾选该线路即可自动创建并下发同名客户端。
- 从端容器日志不需要输出面板安全码，也不会监听 2053 / 2096。
- **主控侧聚合运维**：首页概览与「流量」页同时展示本机 + 全部从端线路（线路在线数、各线路客户端、流量筛选按线路 / 客户端）；「Xray 配置」页顶部可切换配置目标到在线从端，读取 / 保存经命令队列在从端校验并重载，失败自动回滚；「日志」页可切换日志来源到任一从端，并选择最近 100 / 200 / 500 行或按警告 / 错误筛选；「备份」页的完整备份与快照回滚已适配主从状态，快照支持手动删除。
- **订阅限额统一套用**：订阅弹窗中的有效期 / 流量上限 / 重置周期对订阅下所有线路生效；编辑时按第一条线路当前值预填，只有修改后保存才会统一覆盖全部线路客户端，否则各线路保持原有独立配置。

### 已有面板的 VPS 接入（保留原数据）

以已有独立面板（例如已运行的 `os`）转为从端：

1. 先在主控「线路」页新建该线路，**取消勾选「自动生成初始 Reality 入站」**，获取加入令牌。
2. 先备份原数据目录（例如 `panel.json` 与 `traffic_history.json`），不要删除原 `panel.json`。
3. 在从端 `docker-compose.yml` 的 `xray` 服务中加入 `ROLE=node`、`MASTER_URL`、`NODE_JOIN_TOKEN` 三项环境变量，保持原卷挂载与代理端口不变；如果原来通过防火墙 / 宿主机反代暴露了 2053 / 2096，改为只监听 `127.0.0.1` 或直接关闭对应端口映射。
4. 重建容器后，从端会保留原有入站和客户端，首次长轮询 `status` 时上报的本地配置成为主控基线；主控提示分叉时按页面提示选择以哪边为准。从端模式下面板与订阅端口不再监听，原来指向该 VPS 的面板 / 订阅域名反代会失效（例如返回 502）；确认上线后把订阅入口改为主控聚合订阅链接，并清理不再需要的旧反代与防火墙规则。

### 从端应急：主控不可用时切本地面板模式

从端默认没有本地面板入口。若主控长期不可用又需要改从端配置，可在 **从端 VPS** 上通过 CLI 把 state 转为仅监听 `127.0.0.1` 的独立面板并设置管理员密码：

```bash
# 1. 先停容器，避免旧进程覆盖 state 修改
docker stop xray

# 2. 一次性容器转换 state（不传 -admin-pass 会自动生成密码并打印；-admin-user 默认 admin）
docker run --rm \
  -v /srv/docker_data/xray:/etc/xray \
  --entrypoint /app/panel \
  ghcr.io/hongdou9022/xray-lite-panel:latest \
  -state /etc/xray/panel.json -make-standalone -admin-user admin

# 3. 重新启动容器（state 中 role=standalone 优先于 compose 里的 ROLE=node 环境变量）
docker start xray
```

转换会输出 `panel_listen=127.0.0.1:2053`、`sub_listen=127.0.0.1:2096`、`base_path` / `security_code` 与管理员密码，并轮换 Session 密钥、让旧的登录会话失效；面板与订阅都只监听 `127.0.0.1`，通过 SSH 隧道访问：

```bash
ssh -L 2053:127.0.0.1:2053 root@<从端IP>
# 浏览器打开 http://127.0.0.1:2053/<安全码>/
```

> 应急转换后，从端不再长轮询主控；主控中该节点会显示离线。

### 恢复从端模式与配置分叉处理

主控恢复后，在从端执行：

```bash
docker stop xray
docker run --rm \
  -v /srv/docker_data/xray:/etc/xray \
  --entrypoint /app/panel \
  ghcr.io/hongdou9022/xray-lite-panel:latest \
  -state /etc/xray/panel.json -restore-node
docker start xray
```

`-restore-node` 会恢复 `role=node` 并保留 `node_id` / `node_secret`（要求该 state 曾经成功加入过主控）。从端重新上线后，如果从端本地改过客户端或入站，主控会在该线路卡片显示 **「检测到配置分叉」**，并暂停向该节点下发普通修改命令；管理员在页面确认后选择：

- **以从端为准**：主控接受从端当前上报的客户端配置，并重新同步订阅关联；
- **以主控为准**：主控把记录中的客户端配置覆盖写入从端（保留从端凭据、已用流量与到期），从端多出的本地客户端会被移除；节点离线时无法选择。

备份 / 恢复同样不会改变当前主从身份：备份恢复保留当前 state 的运行时 `role` 与节点凭据；快照回滚保留当前在线的主从关系（备份文件里保存的节点与订阅配置仍会恢复）。

## 面板 API 摘要

所有接口都在 `panel_base_path` 之下，除登录外需要登录 Cookie。

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/login` | `{username,password}` |
| POST | `/api/logout` | 退出 |
| GET | `/api/overview` | Xray 状态/日志、入站、本机客户端列表（含订阅链接、实时状态、`reset_period` / `next_reset_at`）、`speed` 实时速率，以及主从模式下的 `nodes` 数组（各从端在线/冲突/Xray/主机与客户端缓存，用于首页、流量、日志等聚合展示） |
| POST | `/api/clients` | `{name,inbound,expire_days,quota_gb,reset_period?,group_name?,alias?,note?}` 新增客户端 |
| POST | `/api/clients/<id>/update` | `{name?,inbound?,enable?,expire_days?,quota_gb?,reset_period?,group_name?,alias?,note?}` 修改 |
| POST | `/api/clients/<id>/reset-usage` | 清零当前配额周期已用流量（保留历史与原始计数） |
| POST | `/api/clients/<id>/renew` | `{days}` 续期有限有效期客户端（过期则从当前时间起算） |
| POST | `/api/clients/<id>/rotate` | 重新生成 UUID + 订阅 token，旧链接与已导入配置立即失效 |
| POST | `/api/clients/<id>/qr` | `{ttl}`（10–3600 秒，默认 60）生成短时二维码链接，返回 `{url,ttl,expires_at,server_time}`；扫描 `<sub_base>q/<token>` 在有效期内 302 到正式订阅 URL，过期返回 410 |
| POST | `/api/clients/<id>/delete` | 删除 |
| GET | `/api/backup` | 下载完整备份 JSON（状态 + 流量历史，含敏感信息，仅管理员） |
| POST | `/api/backup/restore` | 导入备份；保留当前管理员/监听/Xray 路径，自动先快照，失败回滚 |
| GET/POST | `/api/snapshots` | 列出配置快照 / 手动创建快照（最多保留 10 个） |
| POST | `/api/snapshots/<id>/restore` | 回滚到指定配置快照（仅本机配置；保留当前主从关系/线路与现有客户端已用流量计数） |
| POST | `/api/snapshots/<id>/delete` | 手动删除指定配置快照 |
| POST | `/api/clients/reorder` | `{ids,pinned}` 保存客户端排序与置顶 |
| POST | `/api/xray/restart` | 重启 Xray 子进程 |
| POST | `/api/password` | `{old,new}` 修改密码（同时轮换 Session 密钥） |
| GET | `/api/config` | 查看当前生成的 Xray 配置（含敏感信息，仅管理员） |
| GET/POST | `/api/settings` | GET 返回 `security_code` / `base_path` / `role` / 订阅前缀等；POST 支持 `{sub_public_base}` 订阅地址前缀（如 `https://xrsub.example.com`，留空恢复默认）、`{node_host}` 本机线路地址域名（留空 = 公网 IP）、`{line_name}` 本机线路名称（用于线路页、订阅卡片，并直接作为订阅里本机节点的显示名，留空恢复「本机」）、`{default_group_name}` 默认订阅分组名（仅用于未绑定订阅的客户端，留空 = 客户端使用自己的名称）、`{security_code}` 修改面板安全码（6–64 位字母/数字/下划线/连字符；保存后旧路径立即 404，并返回新 Session Cookie） |
| GET/POST | `/api/nodes` | 列出线路（本机 + 从端节点状态/在线/客户端缓存/冲突与待删除）；POST `{name,node_host,port?,sni?,bootstrap?,inbounds?}` 新建线路并返回 `node`、`join_token`、`join_expires_at`（`bootstrap:false` 表示已有面板接入） |
| POST | `/api/nodes/reorder` | 保存线路显示顺序：`{ids}` 必须恰好包含 `local` 与全部从端节点 ID |
| POST | `/api/nodes/local/update` | `{name?,node_host?}` 直接修改主控本机线路名称 / 线路地址 |
| POST | `/api/nodes/<id>/update` | `{name?,node_host?}` 修改从端线路名称 / 地址 |
| POST | `/api/nodes/<id>/join-token` | 重新生成 30 分钟有效的一次性加入令牌（旧令牌立即失效） |
| POST | `/api/nodes/<id>/delete` | 删除线路（仍被订阅引用时拒绝） |
| POST | `/api/nodes/<id>/resolve` | `{choice:"remote"\|"master"}` 解决配置分叉：以从端为准 / 以主控为准 |
| GET/POST | `/api/nodes/<id>/global-config` | 读取 / 修改从端 Xray 全局配置（`log / dns / routing / outbounds`）；GET 返回 `{config,overridden}`，POST 传同样的 JSON 或 `{reset:true}`；要求从端在线且无冲突 |
| GET/POST | `/api/nodes/<id>/inbounds` | 读取（返回入站数组）/ 替换从端入站定义；校验失败或在从端重载失败会自动回滚，拒绝删除仍被客户端引用的入站 |
| GET/POST | `/api/nodes/<id>/logs?lines=200&level=all\|warn\|error` | 获取从端最近 N 行日志（`lines` 最大 500，`level` 可选筛选警告或错误），返回日志、Xray 状态、缓冲行数与抓取时间 |
| POST | `/api/nodes/<id>/clients/<cid>/update` | 远程修改从端客户端（`enable/note/expire_days/quota_gb/reset_period` 及未绑定订阅时的 `name/group_name/inbound` 等；已绑定订阅时改名、切换入站与单独改分组名会拒绝，分组名统一继承订阅） |
| POST | `/api/nodes/<id>/clients/<cid>/delete` | 远程删除从端客户端（已绑定订阅时拒绝） |
| POST | `/api/nodes/<id>/clients/<cid>/reset-usage` / `renew` / `rotate` | 远程清零已用流量 / `{days}` 续期 / 重置凭据，经命令队列下发到从端执行 |
| POST | `/api/nodes/<id>/clients/reorder` | `{ids,pinned?}` 保存指定从端线路的客户端顺序与置顶状态（要求线路在线且无冲突） |
| GET/POST | `/api/subscriptions` | 列出订阅（含线路绑定客户端、流量、到期、状态、聚合链接）；POST `{name,group_name?,note?,lines,expire_days?,quota_gb?,reset_period?}` 新建订阅（名称支持中文；同名客户端优先绑定，否则自动创建；填写限额后统一套用到该订阅下每条线路的客户端，绑定同名客户端也会覆盖这三项并保留凭据与已用流量；绑定客户端分组名统一继承订阅分组名） |
| POST | `/api/subscriptions/<id>/update` | 修改订阅：`{name?,group_name?,note?,lines,expire_days?,quota_gb?,reset_period?,apply_limits?}`；仅当 `apply_limits:true` 时把三项限额统一覆盖到全部线路客户端（否则保留各线路现有值；新勾选线路仍按请求值创建）。改分组名会同步下发到各线路绑定客户端；移除线路会删除对应客户端 |
| POST | `/api/subscriptions/reorder` | 保存订阅显示顺序：`{ids}` 必须恰好包含全部订阅 ID |
| POST | `/api/subscriptions/<id>/rotate` | 一键重置：重新生成聚合订阅 token，并重置所有关联线路客户端的 UUID + 单客户端 token（本地重载，从端命令下发；离线或冲突时会拒绝执行）；保留流量/配额/到期/启用状态 |
| POST | `/api/subscriptions/<id>/delete` | 删除订阅并级联删除所有关联客户端（离线从端记为待删除，上线后补删） |
| POST | `/api/subscriptions/<id>/qr` | `{ttl}`（10–3600 秒，默认 60）生成订阅临时聚合二维码链接 |
| GET | `/node-api/join` / `status` / `poll?wait=N` / `result` | 从端出站长轮询与上报接口（节点凭据头 `X-Node-ID` / `X-Node-Secret`，主控只保存 secret 的 SHA-256；面板页和订阅页之外的 `/node-api/` 不走面板安全码与登录 Cookie） |
| GET | `/api/traffic?range=1d\|3d\|7d\|30d\|month\|months&line=all\|<id>&client=all\|<id>` | 聚合主控本机 + 全部从端的流量历史：返回柱状图 `points`、当前范围 `summary`、当前筛选下各客户端 `clients`（含所属线路）与各线路汇总 `lines`（状态、客户端数、范围流量、本月累计）及近 12 个月 `monthly`；`client` 必须属于所选 `line` |
| GET/POST | `/api/global-config` | 编辑 `log / dns / routing / outbounds` 原始 JSON 段；POST `{reset:true}` 恢复默认 |
| GET/POST | `/api/inbounds` | 读取 / 替换入站定义 JSON 数组（Reality 参数、sockopt、share、`listen` / `public_port` 等）；`listen` 需为 IP（空=0.0.0.0），`public_port` 需为 1–65535（0=使用 `port`） |
| GET | `/qrcode.js` | 面板内嵌的离线二维码生成库 |

订阅路径支持 `?format=base64`（默认）/ `?format=clash` / `?format=json`。`routing.rules` 中若缺少 `api` 规则，面板会自动补在第一条，保证流量统计可用。临时二维码路径 `<sub_base>q/<token>` 同样支持这些 format 参数并会带到重定向后的正式订阅 URL；二维码 token 用面板 Session 密钥 HMAC 签名并带过期时间，无需额外存储，重启面板不会让未过期二维码失效。聚合订阅路径为 `<sub_base>s/<token>`（同样支持 `?format=...`），订阅临时二维码跳转路径为 `<sub_base>s/q/<签名>?...`（保留 `#分组` 片段），过期返回 410。

## 443 端口 SNI 分流部署示例（可选）

如果想让面板 / 订阅地址不带非标端口，同时保留 Xray Reality 在 443 上工作，可以在 443 前放一个纯 TCP 透传的 SNI 分流器（以下以 HAProxy 为例，host 网络）：

```haproxy
# /srv/docker_data/haproxy/haproxy.cfg
global
    log stdout format raw local0
    maxconn 4096

defaults
    log global
    mode tcp
    option tcplog
    timeout connect 5s
    timeout client  1h
    timeout server  1h

frontend sni_443
    bind *:443
    tcp-request inspect-delay 5s
    tcp-request content accept if { req_ssl_hello_type 1 }
    use_backend caddy_https if { req_ssl_sni -i xrpanel.example.com }
    use_backend caddy_https if { req_ssl_sni -i xrsub.example.com }
    default_backend xray_reality

backend caddy_https
    server caddy 127.0.0.1:8443

backend xray_reality
    server xray 127.0.0.1:9443
```

### oc 补充：HAProxy 容器

官方 `haproxy:3.0-alpine` 镜像默认以 `uid=99(haproxy)` 运行，直接绑 443 会 `Permission denied`（`cap_add: NET_BIND_SERVICE` 也无效）。compose 中需加 `user: "0:0"`，并在 `haproxy.cfg` 的 `global` 里写 `user haproxy` / `group haproxy` 让 worker 自动降权：

```yaml
services:
  haproxy:
    image: haproxy:3.0-alpine
    container_name: haproxy
    restart: unless-stopped
    network_mode: host
    user: "0:0"
    volumes:
      - /srv/docker_data/haproxy/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro
    mem_limit: 128m
```

配套改动：

1. 面板入站：`"listen": "127.0.0.1", "port": 9443, "public_port": 443`；订阅前缀 `sub_public_base` 设为 `https://xrsub.example.com`。
2. Caddy 站点块加 `bind 127.0.0.1`（只监听本机 8443，由 HAProxy 转发），`:80` 的跳转目标去掉 `:8443`（80 仍留给 ACME HTTP-01 与跳转）。
3. 防火墙只放行 22 / 80 / 443 / 9000（不再放行 8443 / 2096；2053/2096 只监听 127.0.0.1）。
4. 不要加 PROXY protocol：HAProxy 纯 TCP 透传，Caddy 与 Xray 都按普通 TLS 连接处理。

## 本地构建

```bash
go build -o panel .
go build -race -o panel .   # 可选
```

CI 使用 `golang:1.23-alpine` 构建，运行阶段直接 `FROM teddysun/xray:latest`。

## 安全说明

- 面板安全码（URL 前缀）只是额外的一层隐蔽入口，不能替代登录密码；请同时使用强密码并启用 HTTPS。
- 面板与订阅默认走 **HTTP 明文**，公网使用时建议：限制 2053/2096 来源 IP，或前面套 Nginx/Caddy HTTPS；不要把面板端口暴露成无密码访问（本来就有登录）。
- `panel.json` 含 Reality 私钥、客户端 UUID 与订阅 token，权限务必 `600`，不要提交到任何仓库。
- 面板导出的备份文件同样包含 Reality 私钥、UUID、订阅 token 与管理员密码哈希；只在需要时通过 HTTPS 下载并妥善保管，不要放到公开仓库或公开网盘。`snapshots/` 与 `panel.json` 同目录，建议权限 `700/600`。
- 公开仓库里只有代码和示例模板。

## License

MIT