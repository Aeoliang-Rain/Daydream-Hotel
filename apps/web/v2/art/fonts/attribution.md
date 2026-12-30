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
- 正文使用上游完整可变字体 NotoSansSC-VF.ttf，覆盖旅者、造梦空间和酒店后台的界面及用户输入。标题使用 NotoSerifSC-subset.woff2，代码使用 JetBrainsMono-VF.woff2。两份 WOFF2 均由对应的原始 TTF 生成，保留版权及 OFL 声明。标题子集外的字形回退到随包正文。
- 字体许可仅涉及字库的使用。

## 分发与加载

三款软件从自己的静态资源读取上述三份字体，合计约 17.3 MiB。生成静态包时会校验各字体和许可文件的 SHA-256，并随包提供许可原文。用户可以在「设置 → 声明与隐私 → 字体与许可」阅读。字体文件未包含的字形由系统回退。独立身份验证页有自己的资源和安全边界，不加载酒店登录场景。
