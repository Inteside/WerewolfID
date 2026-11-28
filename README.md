# 狼人杀身份助手 (WerewolfID)

抓取狼人杀（com.c2vl.kgamebox）玩家身份的 Android 工具，支持 root 与免 root 两种模式。

## 原理

游戏身份走两条通道：

1. **6656 长连接（裸 TCP 明文 protobuf）** — 本 APK 抓的就是这条。
   - 帧格式：`[u32 大端长度][protobuf]`
   - 外层：`field1`=header（含 type/timestamp/cid），`field2`=body
   - header：`field1`=type, `field5`=时间戳, `field7`=cid 消息号
   - 身份泄露点：
     - `cid 10203` body.field6 = `{1:userId, 2:roleId}`
     - `cid 10239` body.field4 = `{1:userId, 2:roleId}`
     - `cid 10245` body.field2[] = `{1:roleId, 2:角色名, 3:人数}`（板子配置）
     - `cid 10101/10105/10107/10108` 座位映射（userId↔座位号）
     - `cid 35` 玩家资料（userId/昵称/头像）

2. **HTTPS 接口（需 MITM，本 APK 不处理）** — `werewolfGame/{房间}/werewolf/kill`、`witch/rescue` 等，body 明文 userId。这部分用 Reqable 抓更省事。

## 两种模式

### root 模式
- 要求：设备已 root（Magisk/KernelSU）
- 方式：`su` 运行 `/system/bin/tcpdump` 抓 6656 端口，从 stdout 读 pcap 流解析
- 优点：稳定、不干预网络

### 免 root 模式
- 要求：无，授权 VPN 即可
- 方式：`VpnService` 拦截所有流量，只解析 `src port == 6656` 的 TCP 明文，其余原样转发
- 缺点：会被网易易盾风控标记「开启 VPN」（有封号风险，慎用）

## 构建

用 Android Studio 打开 `WerewolfID/` 目录，直接 Build APK。

或命令行：

```bash
cd WerewolfID
gradle assembleDebug
# 产物：app/build/outputs/apk/debug/app-debug.apk
```

## 使用

1. 安装 APK，打开应用
2. 选模式（root / 免root），点「开始抓包」
3. 进入狼人杀对局（建议开局前就开抓，覆盖整个对局）
4. 身份表实时更新：座位 / userId / 昵称 / 角色

## 局限

- `cid 10203/10239` 的 roleId 泄露随板子/事件类型变化：部分板子死亡播报带 roleId，部分不带（协议本身如此，非本工具问题）
- 身份是「服务端按需泄露」：死一个暴露一个，不是开局一次性下发全员
- 想一次性拿全员身份，用观战回放接口 `excitingGame/info`（见 `lrs_watch.py`）

## 角色字典

1=村民 2=狼人 3=女巫 4=预言家 5=猎人 6=守卫 7=白痴 8=丘比特 9=白狼王 12=企鹅 13=大公鸡 14=熊 15=绵羊
