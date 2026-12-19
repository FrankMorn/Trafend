<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="app/brand/logo-on-dark.svg">
    <img src="app/brand/logo-on-light.svg" width="88" alt="Trafend">
  </picture>
</p>

<h1 align="center">Trafend</h1>

<p align="center">
  見えるから、止められる。あなたのパソコンの全プログラムが、どこへつないでいるのか。<br>
  ふつうの人のためのアプリファイアウォール。macOS と Windows に対応。
</p>

<p align="center">
  <a href="README.md">English</a> · <b>日本語</b> · <a href="README.zh-Hans.md">简体中文</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/macOS-15%2B-000000?logo=apple&logoColor=white" alt="macOS 15+">
  <img src="https://img.shields.io/badge/Windows-10%20%2F%2011%20プレビュー-0078D4?logo=windows&logoColor=white" alt="Windows 10/11 プレビュー">
  <img src="https://img.shields.io/badge/状態-プレビュー版-orange" alt="プレビュー版">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-blue" alt="GPL-3.0"></a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/ja/flow-dark.gif">
    <img src="docs/media/ja/flow-light.gif" width="780" alt="データの流れ：アプリが Trafend を通ってどこへつながるか">
  </picture>
</p>

画面は日本語・英語・簡体字中国語に対応し、システムの言語に合わせて切り替わります（「設定」から変更もできます）。

## なぜ Trafend を作ったのか

2026 年の日本を振り返ってみてください。

6 月、KDDI が運用するメールシステムがゼロデイ脆弱性を突かれ、BIGLOBE、NIFTY、J:COM など 6 社のメールアドレス 1223 万件とパスワード 761 万件が流出しました[^kddi]。同じ月、アフラック生命の顧客と代理店 438 万人分の情報が持ち出され、うち 23 万人分には銀行口座が含まれていました[^aflac]。9 月にはタイムズカーの会員 660 万アカウントの氏名・住所・生年月日が盗まれ、160 万アカウントでは本人確認書類にもアクセスされました[^times]。同じ 9 月、京王グループがランサムウェアの被害に遭い、最大約 1063 万人分の情報が流出したおそれがあります。京王プラザホテルの海外宿泊客約 160 万人分のパスポートの写しも含まれます[^keio]。10 月、第一興商（ビッグエコー）の会員情報 872 万件が流出したおそれがあると発表されました。きっかけは、委託先の社員 1 人のパソコン 1 台がマルウェアに感染したことでした[^dk]。11 月にはニトリが、最大 3762 万件の顧客情報が流出した可能性があると公表しました[^nitori]。

個人情報保護委員会の数字はもっと率直です。4 月から 10 月中旬までに、不正アクセスによる漏えい等の報告は 2094 件。すでに前年度 1 年分の 1.7 倍で、対象は延べ約 2.6 億人分に上ります[^ppc]。日本の人口は 1.2 億人です。あなたの名前、電話番号、メールアドレス、住所は、おそらくもうハッカーフォーラムのどこかの圧縮ファイルに入っています。それも 1 つではなく。

こうした流出は、あなたには止められません。でも、それが次に何に化けるかは、あなたに関係があります。本名入りで、最近買った物にまで触れた「配送のお知らせ」。正規品に見えるインストーラー。「認証方法を更新してください」というリンク。クリックした瞬間から、事件はあなた自身のパソコンの上で起きます。第一興商の 872 万件も、社員 1 人のパソコンから始まりました。

**盗むプログラムが最初にすることは、ネットへの接続です。** いま最も多いのはインフォスティーラー（情報窃取型マルウェア）です。身代金も要求せず、何も壊さず、ブラウザに保存されたパスワードやログイン状態、チャットの履歴をこっそりまとめて、数秒で送り出します。あなたの目はごまかせても、ごまかせないことが 1 つあります。盗んだものは、どこかへ送らなければならないのです。

**AI エージェントが、それをさらに身近にしました。** 2025 年 8 月、改ざんされた開発ツール Nx のパッケージが、インストール時に開発者のパソコンの Claude Code と Gemini CLI を、確認をすべて飛ばすオプション付きで呼び出し、`.env` や鍵、ウォレットのファイルを探させました。2000 件を超える秘密情報がネット上に公開されました[^nx]。今年 2 月はもっと驚く話です。GitHub の issue のタイトルに指示を 1 行忍ばせたところ、Cline プロジェクトが issue の仕分けに使っていた AI ボットがそのとおりに動き、攻撃者はリリース用の認証情報まで手に入れて、改ざんした Cline を公式の名前で公開しました。npm 上には約 8 時間置かれていました[^cline]。AI に任せる権限が大きいほど、誰かに乗っ取られたときに持っていかれるものも大きくなります。

でも、あなたにはそれが見えていますか？パソコンを起動した瞬間から、何十ものプログラムがネットにつなぎ始めます。ブラウザ、チャットアプリ、オフィスソフト、それに名前も聞いたことのない常駐ツールや AI ツールの数々。ほとんどはまっとうな仕事をしています。でも見えないから、どれがそうでないのかも分からない。昔ながらのファイアウォールでも制御はできますが、話すのはポート、プロトコル、IP アドレス。ふつうの人には読めず、結局「許可」を押し続けることになります。

Trafend がやりたいことはシンプルです。**パソコンのすべての通信を、ふつうの言葉にして目の前に並べ、決めるのはあなた。** 見知らぬプログラムが初めて外へつなぐときは、まずあなたに確認します。どこかのツールが夜中に見知らぬ接続先へ数百 MB 送っていたら、お知らせします。AI エージェントがあなたのコードをどこへ送ったのかも、はっきり見えます。

大企業のサーバーへの侵入は防げませんし、ウイルス対策ソフトでもありません。Trafend が守るのは最後の扉、あなた自身のパソコンが何かを外へ送り出す、その瞬間です。

[^kddi]: [The Japan Times, 2026-07-07](https://www.japantimes.co.jp/business/2026/07/07/companies/kddi-passwords-number/)、[SecurityWeek](https://www.securityweek.com/12-million-impacted-by-data-breach-at-japanese-telco-kddi/)
[^aflac]: [SecurityWeek](https://www.securityweek.com/aflac-japan-data-breach-impacts-4-38-million/)、[Aflac Form 8-K, 2026-06-30](https://www.sec.gov/Archives/edgar/data/0000004977/000162828026046124/afl-20260630.htm)
[^times]: [BleepingComputer](https://www.bleepingcomputer.com/news/security/times-car-confirms-data-breach-affecting-66-million-user-accounts/)
[^keio]: [テクノエッジ, 2026-11-24](https://www.techno-edge.net/article/2026/11/24/5804.html)、[@IT](https://atmarkit.itmedia.co.jp/ait/articles/2611/26/news035.html)
[^dk]: [ビジネス+IT](https://www.sbbit.jp/article/cont1/187367)
[^nitori]: [@IT, 2026-11-10](https://atmarkit.itmedia.co.jp/ait/articles/2611/10/news032.html)、[INTERNET Watch](https://internet.watch.impress.co.jp/docs/news/2154931.html)
[^ppc]: [nippon.com（時事通信）](https://www.nippon.com/ja/articles/-/56646)、[サイバーセキュリティ.com](https://cybersecurity-jp.com/news/117908)
[^nx]: [Socket](https://socket.dev/blog/nx-packages-compromised)、[BleepingComputer](https://www.bleepingcomputer.com/news/security/ai-powered-malware-hit-2-180-github-accounts-in-s1ngularity-attack/)
[^cline]: [Cloud Security Alliance](https://labs.cloudsecurityalliance.org/research/csa-research-note-clinejection-prompt-injection-cicd-cache-p/)、[Snyk](https://dev.to/snyk/how-clinejection-turned-an-ai-bot-into-a-supply-chain-attack-4hke)

## 考え方

- **ふつうの言葉で。** 「送信 TCP 443 → 35.186.224.25」ではなく「Spotify が api.spotify.com に接続しようとしています」。ブロックしたときは、どのリストのどのルールによるものか、必ず理由を示します。
- **決めるのはあなた。でも、うるさくしない。** 新しいプログラムが初めてネットにつなぐときは先に確認します。インストール直後の 15 分間は学習期間として静かに見守ります。全画面表示中、プレゼン中、集中モード中、パソコンの前にいないときはポップアップを出さず、戻ってきてから確認します。
- **まず見える。それから止める。** データの流れ、アプリごとの通信量とよく行くサイト、時間ごとの推移。すべて概要ページにあります。分かってはじめて、管理できます。
- **正直に。** 保護が本当に効いているか、Trafend は自分でチェックします。セキュリティ診断は手がかりと根拠を示すだけで、結論を押しつけたり、あなたのソフトに手を出したりはしません。できないことは、できないと言います。
- **データはこのパソコンの中に。** アカウント不要、あなたのデータは一切集めません。Trafend 自身がネットにつなぐのは 3 つだけ。ブロックリストのダウンロード、識別ルールの更新、そして DNS の問い合わせを暗号化して、あなたが選んだプロバイダへ送ることです。

## できること

**新しいプログラムがネットにつなぐ前に、確認します。** 小さなウインドウで、それが誰で、どこへつなぎたいのか、プログラムがどのフォルダにあり、何から起動されたのかを伝えます。答えるまで、その通信は止めておきます。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/ja/prompt-dark.png">
  <img src="docs/media/ja/prompt-light.png" width="340" alt="確認ウインドウ">
</picture>

**エージェント。** AI コーディングツールがどのプロジェクトで動き、あなたのコードや会話をどこへ送っているのかが見えます。ツール自身の利用統計の送信はワンクリックでブロック。ツールが起動したコマンドがつなぐべきでない所へつないだら、確認を促します。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/ja/agents-dark.png">
  <img src="docs/media/ja/agents-light.png" width="780" alt="エージェント">
</picture>

**セキュリティ診断。** 誰かがこのパソコンのポートをスキャンしたり、ログインを繰り返し試みたりすると、すぐに知らせます。パソコンの中で、あなたを見ているかもしれないものも見つけます。端末管理ソフト、HTTPS を復号する証明書、リモート操作ツール、そして怪しい動きをするプログラム。たとえば 5 分おきにきっちり同じ接続先へデータを送っている、夜中にこっそり数百 MB をアップロードしている、といったものです。どれにも根拠を添えて示し、判断はあなたに任せます。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/ja/privacy-dark.png">
  <img src="docs/media/ja/privacy-light.png" width="780" alt="セキュリティ診断：アプリの通信のふるまい">
</picture>

**ほかにも：**

- 暗号化 DNS（Cloudflare、Quad9、AdGuard、AliDNS、Tencent DNSPod）。つながらないときはネットワークの DNS に自動で切り替え、ブロックはそのまま続けます
- 広告とトラッカー、悪意のあるサイト、アダルトコンテンツの 3 種類のブロックリスト。それぞれスイッチ 1 つで
- アプリごとの「ネット接続を許可」スイッチ。特定のサイトだけブロックすることもできます
- ふつうの言葉で書かれた通信の記録。絞り込みができ、誰が、いつ、なぜ、がひと目で分かります
- ホテルや空港の Wi‑Fi のログインページを見分けます。ワンクリックで一時停止。Windows ではアンチチートつきのゲームに道を譲るゲームモードも
- メニューバーに常駐、ログイン時に起動、システム通知

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/ja/home-dark.png">
  <img src="docs/media/ja/home-light.png" width="780" alt="概要">
</picture>

## インストール

**macOS 15 以降：** [Releases](../../releases/latest) から `.dmg` をダウンロードし、Trafend を「アプリケーション」フォルダにドラッグして開きます。Apple の公証済みです。新しいバージョンが出たら Trafend がお知らせするので、「アップデートして再起動」を押すだけです。

初めて保護をオンにするとき、macOS から 2 回確認があります。まず「システム設定」で Trafend のシステム拡張を許可し、次にネットワークコンテンツのフィルタリングを許可します。どこを押せばいいかは、Trafend が順番に案内します。

**Windows 10 / 11（プレビュー）：** [Releases](../../releases/latest) から `trafend-setup-….exe` をダウンロードしてインストールします。管理者権限は不要です。インストーラーにはまだコード署名がないため、SmartScreen が「Windows によって PC が保護されました」と表示します。「詳細情報」→「実行」を押してください。実際にブロックするときは、バックグラウンドサービスを入れるために一度だけ管理者権限の許可を求めます。Windows 版はまだ実機で検証中です。問題があれば [Issue](../../issues) でお知らせください。

## ロードマップ

**いま使えるもの**

- [x] macOS：システム拡張（コンテンツフィルタ + DNS プロキシ）、Developer ID 署名と公証
- [x] 新しいアプリの確認、アプリごとのスイッチ、サイトごとのブロック、学習モード
- [x] 暗号化 DNS、3 種類のブロックリスト、キャプティブポータルの検出、セルフチェック
- [x] データの流れ、通信量の統計、ふつうの言葉の通信記録
- [x] エージェント：AI コーディングツールとそれが起動したコマンドを見分け、プロジェクトごとに整理
- [x] セキュリティ診断：外部からの探り（ポートスキャン、繰り返しのログイン試行）、監視ソフト、HTTPS の復号、リモート操作、怪しい通信のふるまい
- [x] アプリ内アップデート：署名つきの更新パッケージ。システム拡張も一緒に更新
- [x] 英語・日本語の画面

**次にやること**

- [x] 最初の公開版：v0.1.0
- [ ] Windows 版の正式公開：バックグラウンドサービスと実際のブロックの実機検証、コード署名（インストーラーは用意済み）
- [ ] メモリをもっと少なく：メニューバーだけのときはメインウインドウを解放（約 110 MB → 85 MB）、ブロックリストをよりコンパクトに保持

**いずれ**

- [ ] 外から入ってくる接続の管理
- [ ] 自分でルールを書きたい人のための、テキストでのルール編集
- [ ] 複数のデバイス間での設定の同期
- [ ] チーム版：エージェントとアプリの通信ポリシーを、複数のパソコンにまとめて配布

アイデアや問題は [Issue](../../issues) へどうぞ。

## 開発

Go で書かれたコア（`core/`）が DNS、ブロックリスト、判定、記録を担当し、画面（`app/`）は [MyGo](https://github.com/egoist/mygo) と lobe-mygo で作っています。macOS のシステム拡張は `macos/` にあります。実際にフィルタリングしなくても、コアは模擬トラフィックで動くので、どの OS でも開発できます：

```sh
cd app && go run .
```

実行・テスト・ビルドとコードの構成は [docs/dev.md](docs/dev.md)、macOS のビルドは [macos/README.md](macos/README.md)、設計は [docs/design/](docs/design/00-trafend-design.md) を見てください。翻訳は `core/pkg/l10n/catalog/` と `app/l10n/` にあり、中国語の原文をキーにしています。

## ライセンス

[GPL-3.0](LICENSE)。Trafend は自由に使い、調べ、変更し、配布できます。変更したものを配布するときは、そのソースも GPL-3.0 で公開してください。

サードパーティのコンポーネントとデータのライセンスは [docs/licenses/](docs/licenses/)、[app/brand/](app/brand/)、[app/devlogos/](app/devlogos/) にあります。「Trafend」の名前とアイコンはコードと一緒にはライセンスされません。フォークするときは別の名前をつけてください。
