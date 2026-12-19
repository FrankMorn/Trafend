[← Trafend](../README.ja.md)

# なぜ Trafend を作ったのか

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
