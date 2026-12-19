[← Trafend](../README.md)

# Why Trafend

Look at Japan in 2026.

In June, a zero-day in the email platform KDDI hosts for six providers, BIGLOBE, NIFTY and J:COM among them, leaked 12.23 million email addresses and 7.61 million passwords[^kddi]. The same month, someone walked off with the records of 4.38 million Aflac Japan customers and agents, bank account details of 230,000 people included[^aflac]. In September, the names, addresses and birthdays behind 6.6 million Times Car accounts were stolen, and the identity documents of 1.6 million of them were accessed[^times]. That month, ransomware hit the Keio Group: the data of up to about 10.63 million people may have leaked, including copies of some 1.6 million passports of foreign guests at the Keio Plaza Hotel[^keio]. In October, Daiichikosho (BIG ECHO) said 8.72 million member records may have leaked, all because one computer of one employee at a contractor caught malware[^dk]. In November, Nitori announced that up to 37.62 million customer records may have gone out[^nitori].

The Personal Information Protection Commission puts it more bluntly: from April to mid-October, 2,094 leaks caused by unauthorized access were reported, already 1.7 times the whole previous year, about 260 million person-records in all[^ppc]. Japan has 120 million people. Your name, phone number, email and address are most likely in some archive on a hacker forum already, and in more than one.

You can't stop those leaks. But what they turn into next is about you: a "delivery notice" with your real name and the thing you just bought, an installer that looks genuine, a link asking you to "update your verification method". Once you click, it happens on your own computer. Daiichikosho's 8.72 million records started on one employee's computer.

**The first thing a program that steals does is go online.** The most common kind today is the infostealer: no ransom, no damage, it quietly packs up the passwords, sessions and chats your browser keeps and sends them off in seconds. It can fool your eyes, but not this: what it takes has to be sent out.

**AI agents bring it one step closer.** In August 2025, a poisoned release of the Nx developer tools called Claude Code and Gemini CLI on developers' machines as it installed, with the flags that skip every confirmation, and had them go through `.env` files, keys and wallets; more than 2,000 secrets ended up online[^nx]. In February this year it got stranger: someone hid an instruction in the title of a GitHub issue, the AI bot the Cline project used to sort issues did as told, and the attacker went on to get the release credentials and publish a tampered Cline under the official name, which stayed on npm for about 8 hours[^cline]. The more you let an AI do, the more it can take when someone else is giving the orders.

Can you see any of this? The moment you turn on your computer, dozens of programs go online: the browser, chat apps, office suites, and a crowd of background helpers and AI tools you have never heard of. Almost all of them are doing honest work, but you can't see them, so you can't tell which one isn't. Old-school firewalls can control them, but they speak in ports, protocols and IP addresses; ordinary people can't read that, and end up clicking "Allow" all the way.

What Trafend does is simple: **it puts every connection your computer makes into plain words, right in front of you, and lets you decide.** An unfamiliar program reaching out for the first time asks you first; a tool that sent a few hundred MB to a strange address at night gets pointed out; where your AI agent sent your code is there for you to see.

It can't stop a big company's servers from being breached, and it is not antivirus. It guards the last door: the moment your own computer sends something out.

[^kddi]: [The Japan Times, 2026-07-07](https://www.japantimes.co.jp/business/2026/07/07/companies/kddi-passwords-number/), [SecurityWeek](https://www.securityweek.com/12-million-impacted-by-data-breach-at-japanese-telco-kddi/)
[^aflac]: [SecurityWeek](https://www.securityweek.com/aflac-japan-data-breach-impacts-4-38-million/), [Aflac Form 8-K, 2026-06-30](https://www.sec.gov/Archives/edgar/data/0000004977/000162828026046124/afl-20260630.htm)
[^times]: [BleepingComputer](https://www.bleepingcomputer.com/news/security/times-car-confirms-data-breach-affecting-66-million-user-accounts/)
[^keio]: [TechnoEdge, 2026-11-24](https://www.techno-edge.net/article/2026/11/24/5804.html), [@IT](https://atmarkit.itmedia.co.jp/ait/articles/2611/26/news035.html)
[^dk]: [ビジネス+IT](https://www.sbbit.jp/article/cont1/187367)
[^nitori]: [@IT, 2026-11-10](https://atmarkit.itmedia.co.jp/ait/articles/2611/10/news032.html), [INTERNET Watch](https://internet.watch.impress.co.jp/docs/news/2154931.html)
[^ppc]: [nippon.com (Jiji Press)](https://www.nippon.com/ja/articles/-/56646), [サイバーセキュリティ.com](https://cybersecurity-jp.com/news/117908)
[^nx]: [Socket](https://socket.dev/blog/nx-packages-compromised), [BleepingComputer](https://www.bleepingcomputer.com/news/security/ai-powered-malware-hit-2-180-github-accounts-in-s1ngularity-attack/)
[^cline]: [Cloud Security Alliance](https://labs.cloudsecurityalliance.org/research/csa-research-note-clinejection-prompt-injection-cicd-cache-p/), [Snyk](https://dev.to/snyk/how-clinejection-turned-an-ai-bot-into-a-supply-chain-attack-4hke)
