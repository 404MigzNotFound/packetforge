# PacketForge

Build a virtual network and follow a request from the gateway to a server. Each packet carries a record of the devices it reached, the rules that matched and the reason it stopped.

[**Launch PacketForge**](https://404migznotfound.github.io/packetforge/) · [Project case study](https://404migznotfound.github.io/Personal-Portfolio-Migz/#projects/packetforge) · [Release history](CHANGELOG.md)

[![Simulation and browser checks](https://github.com/404MigzNotFound/packetforge/actions/workflows/deploy.yml/badge.svg)](https://github.com/404MigzNotFound/packetforge/actions/workflows/deploy.yml)

## Follow your first packet

1. Finish or dismiss the introductory tour. The starting network already has seven devices.
2. Pause the simulation. Open a row in **Packet log**. Read the route from top to bottom, then expand **What should I check?**
3. Open **Scenarios → Certification missions**. Start with the recommended exercise. Compare a failed packet with a new packet after each change.
4. Return to the sandbox to resume the previous workspace. Use **Share** to export a topology or open it as a practice link.

```mermaid
flowchart TD
  G[Gateway] --> R[Router] --> F[Firewall]
  F -->|Allowed| S[Switch]
  F -->|Blocked| D[Recorded drop]
  S --> N[DNS]
  S --> W[Web]
  S --> B[Database]
```

## Six guided missions

| Exercise | What to inspect |
| --- | --- |
| Subnet and CIDR | The server's return route and default gateway |
| VLAN segmentation | Port membership and allowed traffic between groups |
| NAT and forwarding | Whether the translated destination has the right listener |
| Firewall policy | Which rule matched first |
| Traffic surge | Whether normal clients retain service under simulated load |
| Incident triage | How isolation affects the rest of the network |

Missions are independent practice activities inspired by networking and security exam topics. Medals are local practice records. They confer no vendor credentials.

## Engineering notes

A packet can outlive a policy change. Rechecking a historical packet against today's rules would give the wrong explanation. The [simulator](core/simulation.js) records each decision at arrival. The [diagnosis module](core/diagnosis.js) reads those decisions and distinguishes a policy drop from a later device failure. The [inspector](ui/inspector.js) renders the result and marks the unreached hops.

The canvas renderer and the packet log consume the same simulation state. [Packet replay](core/packet-replay.js) tests draft settings against a separate copy of the mission so a preview cannot change the active run. All packets are synthetic. No real network is scanned or configured.

## Run and contribute

Serve the repository root with `python -m http.server 8000` and visit [localhost](http://localhost:8000/). No application dependencies or account are required. Browser storage keeps the local workspace and results. A share link contains the topology in its fragment, so use fictional device names and addresses.

Use Node.js 24 for the checks. The second test also needs Chrome.

```sh
node --test tests/*.test.js
npm install --prefix ../packetforge-checks --ignore-scripts playwright-core@1.58.2
NODE_PATH=../packetforge-checks/node_modules CHROME_BIN="$(command -v google-chrome)" node --test checks/browser.cjs
```

For a first contribution, add a failing case to the route or diagnostics tests. Include the starting topology and expected packet outcome in the pull request. CI runs the simulator tests and browser journeys before deployment. A new version heading in [the changelog](CHANGELOG.md) publishes matching release notes after the main branch deploys.
