<p align="center">
  <a href="README.md">English</a> · <b>日本語</b> · <a href="README.zh-Hans.md">简体中文</a>
</p>

<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/trafend-dark.svg">
    <img src="docs/media/trafend-light.svg" width="252" alt="Trafend">
  </picture>
</h1>

<p align="center">
  <strong>アプリの接続先を確認し、通信を許可するか自分で決められます。</strong><br>
  macOS と Windows 向けのオープンソースのアプリファイアウォール。アカウントは不要です。
</p>

<p align="center">
  <b><a href="https://github.com/FrankMorn/Trafend/releases/latest">ダウンロード</a></b> &nbsp;·&nbsp; <a href="#インストール">インストール</a> &nbsp;·&nbsp; <a href="#主な機能">主な機能</a> &nbsp;·&nbsp; <a href="#開発">開発</a> &nbsp;·&nbsp; <a href="docs/why.ja.md">なぜ Trafend を作ったのか</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/ja/home-dark.png">
    <img src="docs/media/ja/home-light.png" width="880" alt="通信量の概要">
  </picture><br>
  <sub>画面はすべてサンプルデータを使用しています。</sub>
</p>

## インストール

[リリースページ](https://github.com/FrankMorn/Trafend/releases/latest) からお使いの OS 用のファイルをダウンロードしてください。

| 対応 OS | インストーラー | 保護を有効にするには |
| --- | --- | --- |
| **macOS 15+** | Apple 公証済みの `.dmg` | Trafend を「アプリケーション」に移して起動します。「システム設定」でシステム機能拡張を許可し、続いてネットワークコンテンツのフィルタリングを許可します。 |
| **Windows 10 / 11** （プレビュー版） | `trafend-setup-….exe` | 通常のユーザー権限でインストールできます。初めて通信をブロックするときに、管理者権限でバックグラウンドサービスをインストールします。 |

> [!NOTE]
> Windows 版のインストーラーは未署名のため、SmartScreen の警告が表示される場合があります。

表示言語はシステム設定に従います。アプリの設定で日本語、英語、簡体字中国語に切り替えられます。

## 主な機能

### リアルタイムの通信を確認する

左側に通信中のアプリ、右側に接続先が並びます。線が太いほど転送速度が速いことを示します。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/ja/flow-dark.gif">
    <img src="docs/media/ja/flow-light.gif" width="780" alt="アプリごとの接続先をリアルタイムで表示">
  </picture>
</p>

### 初めて通信するアプリを確認する

たとえば Docker が `production.cloudflare.docker.com` に接続しようとすると、接続先と推奨する操作、その理由が表示されます。今回だけ許可・拒否することも、選択を記憶させることもできます。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/ja/prompt-dark.png">
    <img src="docs/media/ja/prompt-light.png" width="420" alt="Docker の接続リクエスト">
  </picture>
</p>

### アプリ

通信量順に並べると、アプリごとの通信量とブロック回数を比較できます。右側のスイッチをオフにすると、そのアプリの通信を止められます。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/ja/apps-dark.png">
    <img src="docs/media/ja/apps-light.png" width="880" alt="Trafend · アプリ">
  </picture>
</p>

### 通信アクティビティ

統計を開くと、ブロック回数の多いアプリやサイトがわかります。アプリやサイトを選んで履歴を絞り込み、ブロックされた時刻と理由を確認できます。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/ja/activity-dark.png">
    <img src="docs/media/ja/activity-light.png" width="880" alt="Trafend · 通信アクティビティ">
  </picture>
</p>

### AI ツールの通信をプロジェクト別に見る

AI コーディングツールの接続先と、そこから起動したコマンドを確認できます。既知のテレメトリー送信をブロックしたり、コマンドによる予期しない通信を調べたりできます。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/ja/agents-dark.png">
    <img src="docs/media/ja/agents-light.png" width="880" alt="プロジェクトごとの AI エージェントの通信状況">
  </picture>
</p>

### セキュリティ診断

Trafend は毎日自動で診断し、対応を急ぐ項目から順に表示します。手動での再チェックやレポートの書き出しもできます。

- **ネットワーク環境** · ゲートウェイ、DNS、LAN 内の端末、開放ポートを確認し、ポートスキャンや繰り返しのログイン試行を調べられます。
- **プライバシー** · 監視ソフトや遠隔操作ツール、HTTPS 通信の復号の兆候を調べます。過去 7 日間にカメラやマイクを使ったアプリも確認できます。
- **アプリの通信** · テレメトリーの送信先、定期的な通信、送信量の急増を確認できます。通信を制限する前に、項目を開いて根拠を確認できます。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/ja/checkup-dark.png">
    <img src="docs/media/ja/checkup-light.png" width="880" alt="Trafend · セキュリティ診断">
  </picture>
</p>

<details>
<summary><strong>例を見る：5 分おきにデータを送信するプログラム</strong></summary>

同じサーバーに 5 分おきに接続するプロセスは、更新を確認しているだけかもしれません。接続時刻、送信量、実行ファイルの場所を調べてから、通信を制限するか判断できます。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/ja/privacy-dark.png">
    <img src="docs/media/ja/privacy-light.png" width="780" alt="一定間隔で繰り返される通信の記録">
  </picture>
</p>

</details>

### フィルタリングとプライバシー

- **アプリ別のルール** · アプリの通信全体、または特定のサイトだけをブロックできます。導入時は学習モードで確認の頻度を抑えられます。
- **ブロックリスト** · 広告とトラッカー、悪意のあるサイト、成人向けコンテンツを個別に切り替えられます。
- **暗号化 DNS** · 選択したプロバイダーに接続できない場合は、ネットワークの標準 DNS に切り替えてフィルタリングを続けます。
- **ローカル履歴** · 通信履歴は端末内に保存されます。Trafend は更新の確認やブロックリスト、識別ルールの取得のために通信します。

## ロードマップ

- **次の目標** · Windows 実機での検証拡大、インストーラーへの署名、メモリ使用量の削減。
- **今後の構想** · 受信接続の管理、ルールのテキスト編集、端末間の設定同期、チーム向けのポリシー配布。

[変更履歴](CHANGELOG.md) · [不具合の報告・機能の提案](https://github.com/FrankMorn/Trafend/issues)

## 開発

リポジトリのルートで Go を使って起動します。コアが起動していない場合は内蔵コアが立ち上がり、設定から通信をシミュレートできます。

```sh
cd app && go run .
```

[Go コア](core/) · [MyGo UI](app/) · [macOS システム機能拡張](macos/) · [コアの翻訳](core/pkg/l10n/catalog/) · [UI の翻訳](app/l10n/)

[ビルドとテスト](docs/dev.md) · [macOS パッケージ作成](macos/README.md) · [設計資料](docs/design/00-trafend-design.md)

## ライセンス

[GPL-3.0](LICENSE)。Trafend は自由に使い、調べ、変更し、配布できます。変更したものを配布するときは、そのソースも GPL-3.0 で公開してください。

サードパーティのコンポーネントとデータのライセンスは [docs/licenses/](docs/licenses/)、[app/brand/](app/brand/)、[app/devlogos/](app/devlogos/) にあります。「Trafend」の名前とアイコンはコードと一緒にはライセンスされません。フォークするときは別の名前をつけてください。
