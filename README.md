<div align="center">

<img src="assets/banner.jpg" alt="PanCheck" width="880">

**搜到的网盘资源一半是死链？先批量验一遍活，只看有效的。**

逐家调用网盘**官方接口**批量检测分享链接是否有效 · 无缝对接 [PanSou 盘搜](https://github.com/fish2018/pansou)，搜完当场验活

![Python](https://img.shields.io/badge/Python-3.12-blue) ![Docker](https://img.shields.io/badge/Docker-ready-2496ED) ![Providers](https://img.shields.io/badge/%E6%94%AF%E6%8C%81%E7%BD%91%E7%9B%98-10%20%E5%AE%B6-green) ![Dependencies](https://img.shields.io/badge/%E4%BE%9D%E8%B5%96-%E9%9B%B6-orange) ![License](https://img.shields.io/badge/License-MIT-yellow)

### 🌐 在线体验：[check.xunsou.shop](https://check.xunsou.shop)

免部署，打开就能用。

</div>

---

## 界面预览

<img src="assets/screenshot.png" alt="PanCheck 界面" width="880">

## 为什么做这个

用盘搜这类工具搜资源，出来的结果动辄几百条，但实测下来：

- 结果里**中位年龄 536 天，八成超过 90 天**，老链接存活率极低
- 一条条手动点开验活，几百条要点到天黑；全量机器检测又慢，验完黄花菜都凉了

PanCheck 的解法不是“验得更快”，而是**少验、只验值得验的**：

| 优化 | 效果（实测：关键词「庆余年」，盘搜共 563 条） |
| --- | --- |
| ⏱ **时间过滤**：默认只验最近 90 天 | 直接砍掉 450 条老链接，只验 113 条 |
| ⚡ **结果缓存**：验过的链接 48h 内不重复验 | 第二次搜同一个词：**0.5 秒**出结果 |
| 🚫 **死链黑名单**：确认失效的永久记录 | 下次搜到直接剔除、不展示，越用越干净 |
| 🔀 20 线程并发 + 只调官方轻量接口 | 113 条冷启动实测约 **6 秒** |

## 工作流程

```mermaid
flowchart LR
    A[关键词 / 粘贴链接] --> B[盘搜搜索 / 链接提取]
    B --> C{时间过滤<br/>默认 90 天}
    C --> D{黑名单 & 缓存<br/>48h 内验过的跳过}
    D --> E[官方接口并发验活<br/>9 家网盘]
    E --> F[✅ 有效 / ❌ 失效 / ❓ 未知]
    F --> G[死链写入黑名单<br/>越用越干净]
```

## 支持的网盘（10 家可判定）

| 网盘 | 判定方式 | 备注 |
| --- | --- | --- |
| 夸克 | 官方 sharepage token 接口 | 带回资源标题；能区分「提取码不对」；qoark 备用域名同样支持 |
| UC | 官方 sharepage token 接口 | 带回资源标题；能区分「提取码不对」 |
| 阿里云盘 | 匿名分享接口 | 能识别「已被创建者取消」 |
| 百度 | share/verify 接口 | `/s/1xxxx` 短链与 `/share/init?surl=` 长链都支持 |
| 115 | share/snap 接口 | 115cdn、anxia 等备用域名同样支持；能识别「分享已取消」 |
| 123云盘 | share/info 接口 | 带回资源标题；失效信号明确（不存在/过期/取消均可判） |
| 天翼 | getShareInfoByCodeV2 接口 | `/t/` 短链与 `/web/share?code=` 长链都支持；带回资源标题；能识别「审核未通过」 |
| 光鸭 | 匿名分享凭证 + 文件列表两步验证 | 带回资源标题 |
| 迅雷 | 风控令牌（设备签名换 captcha token）+ 分享状态接口 | 参数取自公开客户端实现；能区分「提取码不对」 |
| 移动云盘 | getOutLinkInfoV6 接口（报文 AES-128-CBC 加密） | 仓库内含纯 Python AES 实现（已过 FIPS-197 测试向量），依然零依赖 |
| PikPak / 磁力 | — | PikPak 分享接口强制验证码令牌、磁力没有失效概念，均如实报告「未知」 |

## 判定原则：三态保守，绝不误杀

- ✅ **有效**：官方接口明确返回分享正常
- ❌ **失效**：官方接口明确返回不存在 / 已过期 / 已取消 / 审核未通过等信号
- ❓ **未知**：验证码、限流、超时、未知响应 — 一律未知

> 验活工具最怕误杀：把活链接当死链扔掉，比漏掉一条死链代价大得多。所以 PanCheck 宁可报未知，也不在没拿到明确信号时判死。

## 功能

- **批量粘贴检测**：带链接的整段文案直接粘进来，自动提取链接和提取码，一次最多 200 条
- **盘搜关键词检测**：输入关键词 → 盘搜搜索 → 自动验活，结果页会显示「共找到 N 条 · 过滤老链接 M 条 · 黑名单剔除 K 条 · 缓存命中 X 条」
- **一键复制全部有效链接**，结果可按状态筛选
- 检测结果持久化在 `./data/checkstore.json`（每条约 150 字节，非死链记录 7 天自动清理，死链黑名单永久保留）

## 快速开始

```bash
git clone https://github.com/qianxunbainian/pancheck.git
cd pancheck
docker compose up -d --build
# 打开 http://localhost:8086
```

不用 Docker 也可以（单文件、零第三方依赖）：

```bash
python3 app.py   # 监听 8080
```

**对接盘搜**：默认通过 `host.docker.internal:8085` 访问 PanSou（compose 已配 extra_hosts，PanSou 与 PanCheck 在同一台机器时开箱即用）；PanSou 在其他机器时，设置环境变量 `PANSOU_URL=http://<地址>:8085`。

## API

```bash
# 批量检测（text 自动提取，或 links 数组）
curl -X POST localhost:8086/api/check -H 'Content-Type: application/json' \
  -d '{"text": "https://pan.quark.cn/s/xxxx 提取码: abcd"}'

# 盘搜关键词检测（days: 只验最近 N 天，默认 90，0 = 全部）
curl -X POST localhost:8086/api/pansou-check -H 'Content-Type: application/json' \
  -d '{"kw": "庆余年", "days": 90}'

curl localhost:8086/api/health
```

`/api/pansou-check` 返回示例（节选）：

```json
{
  "found": 563, "filtered_old": 450, "filtered_dead": 0, "from_cache": 0,
  "total": 113, "stats": {"alive": 102, "dead": 8, "unknown": 3}
}
```

## 实现说明

- 单文件 Python 标准库实现（`app.py`，约 600 行），ThreadingHTTPServer + 线程池，无任何第三方依赖
- 缓存键 = 链接身份（`scheme://host/path`，百度长链并入 `surl` 参数）
- 判定逻辑带版本号：升级任何一家的判定后，旧缓存自动作废重验；死链黑名单不受版本影响，永久有效
- 迅雷、光鸭的判定逻辑参考了 [fish2018/pansou](https://github.com/fish2018/pansou) 上游 check_service 的公开实现，特此致谢

## 路线图

- [ ] 更多网盘（PikPak 等）
- [ ] 检测历史与黑名单导出
- [ ] 定时巡检指定关键词，新增有效资源推送

## 赞赏

如果 PanCheck 帮你省了时间，可以请作者喝杯咖啡。赞赏会用来续服务器，让这个工具一直维护下去。程序界面右上角的「赞赏支持」里也是这两张码。

<div align="center">

| 微信支付 · 千寻百念工作室 | 支付宝 · 寻搜软件开发 |
| :---: | :---: |
| <img src="assets/donate-wechat.png" width="250" alt="微信支付收款码"> | <img src="assets/donate-alipay.jpg" width="250" alt="支付宝收款码"> |

</div>

## 免责声明

仅供个人自用与学习研究。判定结果来自各网盘公开接口的即时响应，不保证与网盘官方最终处理一致；请勿用于任何违反网盘服务条款的用途。

## License

MIT
