# Project Scope

*Last updated 28 November 2026.*

## 1. What Is This?

Companies describe their cloud setup (servers, storage, who may access what) in code. Mistakes in that code let attackers in.

We are building **a team of AI helpers that reads this code and acts like a security team**:

1. One AI plays the **attacker** and looks for ways to break in.
2. Another AI plays the **sceptic** and throws out anything that isn't real.
3. A third AI plays the **defender** and fixes the problem.
4. The attacker **tries again** to check the fix worked.
5. Finally, it shows **which rules** the problem broke, so the company can prove to its auditor that it's fixed.

**In one line:** find the way in, fix it, prove it, and show the auditor.

## 2. Who Is It For?

**Fintech companies**: payment apps, digital banks, lenders. They:

- keep their systems on Amazon's cloud (AWS)
- handle card payments, so they must follow **PCI DSS** (the card-industry security rules)
- in the EU, must also follow **DORA** (the EU law on how financial firms handle IT risk)
- go through a security audit every year

**The people who use it:**

| Who | Their problem | What they get |
| --- | --- | --- |
| The engineer who runs the cloud setup | Security tools shout hundreds of warnings, and most don't matter | Only the real problems, each with a ready-made fix |
| The person who prepares audits | Collecting proof by hand takes weeks | A report saying what was wrong, which rule it broke, and when it was fixed |
| The head of security (who pays) | Small team, strict audits, new threats every week | Fewer audit problems and faster fixes |

*These are our best guesses. We still need to confirm them by talking to 10 to 15 real people in these jobs.*

## 3. How Does It Work?

### The big picture

```mermaid
flowchart TB
    subgraph IN["📥 What goes in"]
        CODE["Company's cloud setup code<br/>(servers, storage, access rules)"]
        APP["Company's app code<br/>and the libraries it uses"]
    end

    subgraph KNOW["🧠 Our knowledge graph (one connected map)"]
        PUB["Public security knowledge<br/>attack tricks · exploited flaws · mistake types<br/>security checks · PCI DSS & DORA rules"]
        OWN["Our own links<br/>warning → rule · resource → attack"]
        PIN["The company's own setup<br/>pinned onto the map"]
        PUB --- OWN --- PIN
    end

    subgraph CHECK["🔍 Automatic checks"]
        SCAN["Security scanner<br/>flags insecure settings"]
        LIBS["Library check<br/>known holes · is the bad code used?"]
    end

    subgraph TEAM["🤖 The AI security team"]
        ATT["4 attackers working in parallel<br/>access · data · internet-facing · libraries"]
        SCEP["Sceptic<br/>throws out anything the code doesn't support"]
        JOIN["Connector<br/>joins small problems into one full route"]
        DEF["Defender<br/>writes the fix"]
        RE["Attacker tries again<br/>on the fixed code"]
        ATT --> SCEP --> JOIN --> DEF --> RE
        RE -- "still gets in<br/>(up to 3 tries)" --> DEF
    end

    subgraph OUT["📄 What comes out"]
        FIX["Fixes<br/>code changes, ready for a person to approve"]
        REP["Evidence report<br/>attack routes · fixes · PCI DSS & DORA rules"]
    end

    CODE --> SCAN
    APP --> LIBS
    CODE --> PIN
    SCAN --> PIN
    LIBS --> PIN
    KNOW <--> TEAM
    SCAN --> ATT
    LIBS --> ATT
    RE -- "can't get in = fix holds" --> FIX
    RE --> REP
    HUMAN["👤 Human expert<br/>approves the rule links"] -.-> REP
    BUDGET["💰 Spending limit + live view<br/>on every run"] -.-> TEAM
```

*How to read it:* the company's code goes in at the top. Automatic checks find known problems. Our knowledge graph gives the AI team everything known about attacks and rules. The AI team attacks, double-checks, connects, fixes and re-tests. Fixes and an evidence report come out at the bottom. A person approves the rule links, and every run has a spending limit.

### Step by step

| Step | What happens |
| --- | --- |
| **1. Read** | It reads the company's cloud setup code, and the list of software libraries their apps use |
| **2. Scan** | A standard security scanner flags known mistakes. A second check looks up which libraries have known security holes |
| **3. Attack** | Four AI attackers work at the same time, each on a different area: who has access, where the data is, what is open to the internet, and the vulnerable libraries |
| **4. Double-check** | A sceptic AI checks every attack against the actual code and throws out anything that isn't supported |
| **5. Connect** | Small problems that lead into each other are joined into one full attack route |
| **6. Fix** | A defender AI writes the fix: changing the cloud setup, or upgrading a vulnerable library. If the fix doesn't work, it gets the reason and tries again, up to 3 times |
| **7. Check the fix** | The attacker tries again on the fixed code. If it can't get in, the fix holds |
| **8. Report** | A report lists every attack route, the fix, and the PCI DSS and DORA rules involved |

**Behind all of this is one big "map" of security knowledge.** Picture a wall with pins and strings: every known attack method, software flaw and rule is a pin, and the strings show how they connect. The company's own setup is pinned to the same wall, so the AIs can follow the strings from "this app" all the way to "this rule". This map is our own **knowledge graph** (see section 4).

**Costs are capped.** Every run has a fixed budget, and you can watch the AIs work live.

## 4. Our Knowledge Graph

**We built our own knowledge graph.** We took many public security sources and joined them into **one connected map** (the "wall with pins and strings" from section 3). Today it has about **5,400 pins** (facts) and **17,000 strings** (connections between them). We can rebuild it at any time with one command, so it stays up to date.

On every run, **the company's own setup is pinned onto the same map**: their apps, servers and access rules, the security mistakes found in them, and any vulnerable software libraries they use. That's how the AI agents can follow the strings from "this app" to "this attack" to "this rule".

The AI agents use the map in two ways:
- **Following the strings**, for example: "what is connected to this app?" or "how does this mistake lead to a PCI DSS rule?"
- **Searching the text**, for example: "find attacks that steal passwords from a server". This works offline.

We tested that the map has no broken connections and that the AI agents really use it during a run.

### The sources inside the knowledge graph

All of these are public and free to use.

| Source | In plain words |
| --- | --- |
| **MITRE ATT&CK** | A big list of the tricks real attackers use (about 700) |
| **CISA KEV** | The US government's list of software flaws that attackers are using right now (about 1,800) |
| **CWE** | A list of common kinds of programming and setup mistakes (about 950) |
| **CAPEC** | A list of attack patterns that use those mistakes (about 560) |
| **MITRE Mappings Explorer** | Links between attack tricks and the AWS features, defences and rules that stop them |
| **Prowler** | A free set of AWS security checks, each linked to the PCI DSS and DORA rules it covers |
| **AWS Security Hub** | Amazon's own security checks, each linked to PCI DSS rules. When it agrees with Prowler, we're more confident |
| **NIST 800-53** and the **CRI Profile** | Two well-known lists of security controls. The CRI Profile is made for banks and financial firms |
| **PCI DSS** and **DORA** | The rules themselves. We use the rule numbers, not their copyrighted text |

### What we added ourselves

| Our addition | In plain words |
| --- | --- |
| **Scanner-to-rules links** | Which scanner warning matches which Prowler and AWS check, so every warning can be traced to a rule |
| **Gap links** | For warnings that had no rule at all, the AI suggested one, with a written reason. A human expert still needs to approve these |
| **Resource-to-attack links** | Which kinds of cloud resources (a database, a server, a login role) are usually targeted by which attacks |

### Checked fresh on every run (not stored)

| Source | In plain words |
| --- | --- |
| **OSV** | A database of security holes in software libraries, and which versions are affected |
| **EPSS** | A daily score for how likely each security hole is to be used by attackers |
| **Checkov** | A free scanner that reads the company's cloud setup code and flags insecure settings |

### Test projects

For testing, we use practice projects that were built to be insecure on purpose (**TerraGoat**, **CloudGoat**), plus our own small payment app (**finapp**). Because we know the real way in, we can check whether the AI finds it.

## 5. Where We Are Now

**The whole idea works on test projects.** Everything in section 3 is built and running.

| Test | Result |
| --- | --- |
| 5 CloudGoat practice projects (first test) | Found the real way in for **3 of 5** |
| Our payment app (finapp) | **Found the full way in and fixed it** by upgrading a vulnerable library. The attacker could no longer get in |
| Fixes in general | Most fixes hold when the attacker tries again |

Since that first test we have improved the sceptic, the joining of small problems, the vulnerable-library checks and the knowledge map. The next test will show the new score.

## 6. What Is Not Finished Yet

- **A human expert still has to approve the rule links.** Until then they are drafts, not proof an auditor would accept.
- **We have tried only one AI model** (Qwen3, through Amazon's cloud). A comparison with Claude is planned.
- **It only reads code.** It does not attack real running systems, so it can't see problems that only show up when an app is running.
- **Some fixes are the bare minimum.** For example, upgrading a library blocks the attack, but a person may also want tighter access rules.
- **Only Amazon's cloud (AWS) is supported so far.**

## 7. What Comes Next

1. Run the full test again to measure the improvements.
2. Have a PCI DSS expert check the rule links.
3. Compare our AI model with Claude.
4. Package it as a first product: a simple demo, clear instructions, and one example report.

*More detail: [the full design](fintech-mvp-definition.md) and [the build plan](../ROADMAP.md).*
