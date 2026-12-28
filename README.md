# DNS Log Monitor

自宅LANで運用するDNSログ監視アプリ。VirtualBox上のUbuntuにdnsmasqでDNSサーバーを構築し、iPhoneのDNSクエリを観測して、広告配信ドメインを特定・ブロックするために作成。

## 流れ
観測 → 仕分け → 特定 → 遮断 → 検証

## 技術
- Python（標準ライブラリのみ）
- dnsmasq
- Ubuntu 24.04（VirtualBox）

## できること
- DNSクエリの生ログ表示
- ドメインごとの集計と説明
- 広告ドメインの特定とブロック確認
