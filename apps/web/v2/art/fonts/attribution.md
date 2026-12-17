# 随包字体核对记录

核对范围为本包的三套可变 TTF。每个上游许可文件与字体内部 name 表均标明 SIL Open Font License 1.1。下载后将六个文件的 Git blob 标识与 Google Fonts 仓库目录返回值比对，另记录每个文件的 SHA-256。版本、字重范围、原始 URL 和散列见 [sources.json](sources.json)。

| 角色 | 原文件与许可 | 保留信息 |
| --- | --- | --- |
| 界面 | [Noto Sans SC](https://github.com/google/fonts/tree/main/ofl/notosanssc) · [许可原文](NotoSansSC-OFL.txt) | Adobe。原许可头列出保留名称 Source |
| 迎宾和组合字 | [Noto Serif SC](https://github.com/google/fonts/tree/main/ofl/notoserifsc) · [许可原文](NotoSerifSC-OFL.txt) | 上游许可文件列 Google，实际字体元数据列 Adobe。两份声明均保留 |
| 日志、代码 | [JetBrains Mono](https://github.com/google/fonts/tree/main/ofl/jetbrainsmono) · [许可原文](JetBrainsMono-OFL.txt) | JetBrains Mono 项目作者 |

## 这次可以怎样用

依据 [SIL OFL 1.1 正文](https://openfontlicense.org/open-font-license-official-text/) 和 [官方 FAQ](https://openfontlicense.org/ofl-faq/) 中 1.1、2.6 以及应用分发相关说明，可把原字体用于商业与开源软件、自托管网页、标志和印刷品。字体许可不要求软件、文档或标志随之使用 OFL。把字体仅用于设计作品无须在标志旁标出字体作者。

- 随应用或网页提供字体文件时，保留版权、许可声明与完整许可。保留每套 OFL.txt 以及汇总的 [NOTICE.txt](NOTICE.txt)，在第三方许可入口提供可读副本。网页自托管也要让许可可访问。
- 字体文件继续采用 OFL。不得单独销售字体，不得把字体并入其他代码许可证，也不能擅自借字体作者名义为修改版背书。
- 本次保留上游完整 TTF，使用 CSS 别名统一加载，不改字体文件。以后若裁剪字形、改变字重或转换格式，须核验是否构成修改，遵守保留名称条件，重新检查字形、排版及授权。网页裁剪通常构成修改。
- 字体授权只涉及字库的使用。未对“星轨云鲸”图形和文字做商标近似检索。

## 分发与加载

字体原件合计约 41.1 MiB。桌面和 Android 使用本地资源，网页从同源服务加载，按需加载标题与代码字体并缓存。禁止从操作系统复制同名字体冒充固定版本。发布更新时把字体与许可一起锁定，重新生成清单和截图。阅读器对 PDF 内部嵌入子集的呈现可能略有差异。
