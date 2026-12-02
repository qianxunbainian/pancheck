# PanCheck 网盘分享链接失效检测

批量检测网盘分享链接是否还活着。逐家调用网盘**官方接口**判定，三态保守策略：只有拿到明确信号才判「失效」，拿不准的一律「未知」，不误杀。

## 支持的网盘（9 家）

夸克 / UC / 阿里云盘 / 百度 / 115 / 123云盘 / 天翼 / 光鸭 / 迅雷

- 百度支持 `/s/1xxxx` 短链和 `/share/init?surl=` 长链两种形态
- 迅雷走其风控令牌流程（设备签名换 captcha token 后查分享状态），参数取自公开客户端实现

## 功能

- **批量粘贴检测**：把带链接的整段文案粘进来，自动提取链接和提取码
- **盘搜关键词检测**：对接 [PanSou](https://github.com/fish2018/pansou) 的搜索结果直接逐条验活（需自备 PanSou 服务）
  - **时间过滤**：默认只验最近 90 天的资源（可选 30 / 90 / 180 / 全部）——老资源存活率极低，不陪跑
  - **结果缓存**：验过的链接 48 小时内不重复验
  - **死链黑名单**：确认失效的永久记录，下次搜到直接剔除、不展示
- 一键复制全部有效链接

## 部署

```bash
docker compose up -d --build
# 打开 http://localhost:8086
```

检测结果（含黑名单）持久化在 `./data/checkstore.json`，已通过 volume 挂载，容器重建不丢。

盘搜对接默认走 `host.docker.internal:8085`（docker-compose 已配 extra_hosts）；PanSou 在别的机器上时，改环境变量 `PANSOU_URL` 即可。

## API

```bash
# 粘贴文本/链接批量检测
curl -X POST localhost:8086/api/check -H 'Content-Type: application/json' \
  -d '{"text": "https://pan.quark.cn/s/xxxx 提取码: abcd"}'

# 盘搜关键词检测（days 可选，默认 90，0 = 全部）
curl -X POST localhost:8086/api/pansou-check -H 'Content-Type: application/json' \
  -d '{"kw": "庆余年", "days": 90}'

curl localhost:8086/api/health
```

## 技术说明

- 单文件 Python 标准库实现，无第三方依赖（`app.py`），多线程并发检测
- 缓存键为链接身份（scheme://host/path，百度长链并入 surl）；判定逻辑带版本号，升级判定后旧缓存自动作废，死链黑名单永久有效
- 非死链的缓存条目 7 天自动清理，文件体积可控（每条约 150 字节）

## 免责声明

仅供个人自用与学习研究。判定结果来自各网盘公开接口的即时响应，不保证与网盘官方最终处理一致。
