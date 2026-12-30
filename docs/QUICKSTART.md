# Quick start

Three machines: a small **server** with a public address that is always on
(Ubuntu), and **two computers** of yours (Ubuntu or macOS). Ten minutes, and
your two computers reach each other wherever they are.

Before you start, let UDP port 443 in to the server in your hosting provider's
firewall ("security group"). Nothing on the server can do that for you.

## 1. The server

Run this on the server:

```sh
curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/main/install.sh | sh
```

Answer the questions; Enter takes the answer in `[brackets]`. Choose **the
lighthouse**. Many cloud servers sit behind a NAT and have no public address of
their own: then type the one that your provider's console shows. At the end, say yes to showing the **join string**
(`meshd://...`). Copy it, and keep it to yourself: it is a secret.

## 2. The first computer

Run the same command on your first computer:

```sh
curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/main/install.sh | sh
```

Choose **a node**, paste the join string (it stays hidden) and accept the name.
The computer shows a code and waits.

On the server, approve it, after you have compared the code:

```sh
sudo meshd-setup
```

Choose **approve a computer** and answer `y` (Enter alone means no). The
computer finishes by itself; accept the offer
to start meshd now and at every boot.

## 3. The second computer

The same as the first: run the command, choose **a node**, paste the join
string, and approve it on the server with `sudo meshd-setup`.

## 4. Check that it works

On either computer:

```sh
sudo meshd status
```

It shows `lighthouse: ... up` and the other computer with its name and address,
such as `laptop` and `10.77.0.3`. Reach it by name, with `.mesh` after it:

```sh
ping laptop.mesh
```

`direct` in the status means the two computers talk to each other; `relayed`
means the server passes their (encrypted) packets on.

## Where to go next

- [INSTALL.md](INSTALL.md): everything the wizard does, and by hand.
- [Back up the server](INSTALL.md#backup-and-restore), once your computers
  have joined.
- [Reach a whole home network](INSTALL.md#a-subnet-router) or
  [use a computer as your way out](INSTALL.md#an-exit-node).
- [When it does not work](INSTALL.md#troubleshooting).
- [Remove a lost computer](INSTALL.md#revoking-a-machine).
