# Authentication assets

The independent identity service includes the project’s star-trail whale, day and night illustrations, a static login screen, an offline browser verification worker and its own styles. No third-party service supplies scripts at runtime.

## Font

The project’s Noto Sans SC variable font is redistributed as a subset in hotel.woff2. Copyright 2014–2021 Adobe. The full license is provided in NotoSansSC-OFL.txt. The project includes the original file, attribution, source URL and hashes in apps/web/v2/art/fonts. The subset was made with fontTools 4.60.1 from NotoSansSC-VF.ttf for the characters in access.html and access.js, ASCII, punctuation, bullets and ellipsis. Regenerate after changes to the copy. User-provided text outside that set may require system fallback.

## Verification library

The worker loads the original browser module and glue code of [spow v0.7.0](https://github.com/sebadob/spow/tree/f0dc9ede0e9013ae07e97fcbf21ffab16ce53282/prebuilt/browser/wasm), Apache License 2.0. The complete upstream license is stored as spow/LICENSE and distributed as SPOW-LICENSE.txt. Upstream copyright and licensing terms apply. Both files are byte-identical to the corresponding files at the linked commit.

| File | SHA-256 |
| --- | --- |
| spow-wasm_bg.js | 92ff08340687902d42ee90f5fdb7af9a4907e20ff21a408fc1da7aea30b149a9 |
| spow-wasm_bg.wasm | 9f541c656d00ab5b9705a47cc5942bc4194d3efb7e24509dbcc0af2f05571839 |
| LICENSE | c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4 |
