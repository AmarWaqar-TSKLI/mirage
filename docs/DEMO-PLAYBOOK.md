# Mirage: presentation playbook

**9 minutes**, then 1 minute of questions. Three people, in this order:

| Time | Who | What |
|---|---|---|
| 0:00 – 1:35 | **Hussain** | Slides 1–4: intro, the problem, the idea, how it works |
| 1:35 – 2:40 | **Haseeb** | Slides 5–6: the six baits, the threat score |
| 2:40 – 5:40 | **Amar** | Live demo |
| 5:40 – 7:10 | **All three** | Slide 8, work distribution: each person shows their code in VS Code |
| 7:10 – 7:20 | **Hussain** | Slide 9: thank you, questions |
| 7:20 – 10:00 | All | Questions (about 2½ minutes of spare time) |

By the time the demo starts, Hussain and Haseeb have already explained the decoys, the six baits and the threat score. **The demo does not explain the system again.** Amar runs one command and says, in a sentence, what is happening on screen.

---

## Get the demo ready (before class)

Do this before walking in. It takes about 30 seconds if the lab was built before. (On a laptop that never ran Mirage, see *Running it on another laptop* at the end.)

```bash
cd ~/Projects/IS_Project
sudo systemctl start docker     # only if Docker is not running
./demo setup
```

`./demo setup` starts everything, puts 3 hacker machines in the lab, sets Mirage to only watch, clears the dashboard, and prints a **sign-in link** like `http://127.0.0.1:8000/#key=…`.

Then open three desktops (Super + 1, 2, 3 to switch):

| Desktop | What to open | Notes |
|---|---|---|
| **1 · Slides** | Browser: the deck, in Present mode (▶ button, top right) | Hussain and Haseeb present from here |
| **2 · Demo** | **Left half:** browser with the sign-in link from `./demo setup` (the dashboard, port **8000**). **Right half:** a terminal in `~/Projects/IS_Project`, font made big (Ctrl + `+` three times) | The top bar of the dashboard must say **Operator**. If not, open the link again: `./demo key` prints it |
| **3 · Code** | VS Code with the repo open, these tabs ready: `controller/app/decoy_control.py`, `controller/app/risk.py`, `controller/app/response_engine.py`, `controller/app/engine.py` | For the code part after the demo |

Check before you start: the dashboard says **"Airspace clear"** and nothing is on the map.

> Do not run `docker system prune` before the evaluation. Rebuilding the lab takes about 30 minutes. If `./demo setup` is slow, that is what is happening: start early.

---

## Hussain · slides 1–4 (0:00 – 1:35)

**Slide 1 · Mirage** (15 s)
"Hi, we are Group 5 and our project is Mirage. In one line: Mirage puts traps inside a network, catches the attackers who fall for them, and stops them on its own."

**Slide 2 · The problem** (30 s)
"Once an attacker is inside a network, it looks like a normal user: it logs in, looks around, copies files. Firewalls only guard the door. Alarm systems only catch attacks they have seen before, and real alerts get lost among false ones. So attackers stay hidden for weeks."

**Slide 3 · Our idea** (20 s)
"Our idea: make the network lie. We plant fake systems and fake secrets that no real employee needs. So anyone who touches one can only be an attacker. No guessing, no false alarms."

**Slide 4 · How it works** (30 s)
"Three parts. The attacker, using real hacking tools. Three decoys: a fake company website, a fake server and fake cloud storage. And Mirage. Every time the attacker touches a decoy, the decoy tells Mirage, and Mirage decides what to do."
"Haseeb will explain what the attacker finds and how Mirage decides."

## Haseeb · slides 5–6 (1:35 – 2:40)

**Slide 5 · Six baits** (35 s)
"Inside the decoys we planted a trail of six baits, each leading to the next. robots.txt points to a hidden backup file. The backup file leaks a password. The password logs into our fake server, where the attacker finds cloud keys. The keys open our fake cloud storage, and inside is the prize: passwords.xlsx. Every bait is unique, so we always know what was taken and how deep the attacker got."

**Slide 6 · The threat score** (30 s)
"Every attacker gets a threat score from 0 to 100. Below 40, Mirage just watches. From 40, it slows the attacker down. At 75, it blocks it on every decoy and cuts its session. Nobody has to press anything."
"Amar will now show it live." *(Skip slide 7 or show it for a second, then switch to Desktop 2.)*

---

## Amar · the demo (2:40 – 5:40)

Switch to **Desktop 2**. Dashboard on the left, hacker terminal on the right.

**Before typing** (10 s)
"On the left is Mirage's dashboard. On the right is the hacker's machine. Right now Mirage is only watching."

Type:
```bash
./demo run
```

The demo has three parts. It stops after each one and waits for you to press **Enter**, so take your time.

### Part 1 · the hacker gets in (about 60 s)

The attack runs by itself. A new phase starts about every 8 seconds, with a countdown bar in between. Say one short line per phase:

| When the terminal shows | Say |
|---|---|
| PHASE 1–2 (RECON, ENUMERATE) | "It scans the network and looks for hidden pages." |
| PHASE 3 (robots.txt) | "First bait. On the left: a hostile target, T-01." |
| PHASE 4 (backup folder) | "The backup file. It now has a password." |
| PHASE 5 (deploy box) | "It logs in to our fake server with that password." |
| PHASE 6–7 (cloud keys, storage) | "Cloud keys, then the passwords file. All six baits." |
| MISSION COMPLETE | "It took everything, and everything it took is fake." |

The terminal now says **▸ press ENTER → the hacker comes back from a new machine**.

### Part 2 · the hacker comes back (about 10 s)

Say first: "Now we switch Mirage on. The hacker comes back from a different machine, with a different IP, using the password it stole."
**Press Enter.**

| Terminal shows | Say |
|---|---|
| ✔ logged in | "The password works once…" |
| ✖ BLOCKED | "…and Mirage recognises its own bait. Different IP, same hacker. Blocked." |

Point at the dashboard: it says **T-02 is T-01 on a new address**.

The terminal now says **▸ press ENTER → a new hacker attacks, Mirage is on guard**.

### Part 3 · a new hacker is stopped (about 45 s)

Say first: "Last, a brand-new hacker, and this time Mirage is on guard from the start."
**Press Enter.**

| Terminal shows | Say |
|---|---|
| PHASE 1–4 | "Same moves as before. Watch its threat score climb on the dashboard." |
| PHASE 5 (deploy box) | "It logs in. The score passes 75…" |
| MISSION FAILED | "…blocked on every decoy. It never reached the cloud storage, and nobody pressed a button." |

"That's the demo." Switch back to **Desktop 1** and go to **slide 8**.

---

## All three · work distribution and code (5:40 – 7:10)

Slide 8 stays up. Each person says one line about their part, then switches to **Desktop 3** and shows their file for about 30 seconds.

**Hussain** · `controller/app/decoy_control.py`, line 55
"I built the evaluation and the part that makes a block reach every decoy. When Mirage decides to block, this sends the block to every decoy, each with that decoy's own key."

**Haseeb** · `controller/app/risk.py`, line 28, then `controller/app/response_engine.py`, line 76
"I built the fake cloud storage, the threat score and the response. The score is four things added up: how far along the trail, how many attack techniques, how many baits taken, and how busy the attacker is. `execute_containment` is the block: it cuts the session, tells every decoy to refuse the address and saves evidence."

**Amar** · `controller/app/engine.py`, line 21 and line 78
"I built the website and server decoys, the detection and the dashboard. Line 21 works out which bait leaks which secret. Line 78 is what you saw in part 2: if a stolen secret is used from an address that never found it itself, it is the same hacker."

**Hussain** · slide 9 (10 s)
"Thank you. We are happy to take questions."

---

## Practising

1. `./demo setup`
2. `./demo run`, pressing Enter at each prompt.
3. To go again: `./demo setup` (it clears everything and puts Mirage back to only watching).
4. When done for the day: `./demo down`.

Time a full run once with all three of you. Stop at 7:20.

---

## Running it on another laptop

If Amar's laptop will not connect to the projector, the same demo runs on any laptop with Docker.

**Days before (needs internet, 20 to 30 minutes):**
```bash
git clone https://github.com/AmarWaqar-TSKLI/mirage.git
cd mirage
./demo install
```
`./demo install` makes that laptop's own keys and fake credentials and builds every container. After that, nothing needs the internet.

**Check it works:** `./demo setup`, then `./demo run`, then `./demo down`.

**On the day:** the same as above: `./demo setup`, open the sign-in link it prints, then `./demo run`.

**Slides on that laptop:** `submissions/project-presentation/Group5_presentation.pptx` (PowerPoint, LibreOffice or Google Slides), or `docs/Mirage-slides.pdf` full screen in any PDF viewer.

**What the laptop needs:**

| Laptop | Needs |
|---|---|
| Linux | Docker Engine with the Compose plugin, git, python3 |
| macOS | Docker Desktop, git (python3 comes with the Xcode tools) |
| Windows | Docker Desktop with WSL 2, then run every command inside the Ubuntu (WSL) terminal, with the repo cloned inside WSL |

Do not run `docker system prune` on it afterwards, or the 20 to 30 minute build starts again.

## If something goes wrong

| Problem | Fix |
|---|---|
| `./demo run` says "run ./demo setup first" | Run `./demo setup`, then `./demo run` |
| Dashboard says **Read-only** | Open the sign-in link again (`./demo key` prints it) |
| Dashboard stops moving | Refresh the page (F5). Nothing is lost |
| Docker not running | `sudo systemctl start docker`, then `./demo setup` |
| Anything strange mid-demo | Keep talking. Ctrl+C, `./demo setup`, `./demo run` again: under a minute |
