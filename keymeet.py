"""
KeyMeet - a Diffie-Hellman key exchange lab.   Run:  python keymeet.py

Data Security and Privacy (BAD703) | Group-V
Jaswanth (1ME23AI008), Bharath (1ME23AI007), Nagasai (1ME23AI033), Vamsi (1ME23AI015)

Three lanes: Alice | the open wire | Bob. Press "Next step" to watch the exchange
happen one move at a time. Turn Eve on to see what an eavesdropper (or an attacker
who changes messages) can do.
"""

import time
import tkinter as tk

import dhcore as dc

# ---- look and feel (light, warm paper theme) ----
BG, CARD, LINE = "#FAF6EF", "#FFFFFF", "#E6DFD0"
INK, MUTED, FIELD = "#2B2B2B", "#8A8478", "#F4F0E6"
ALICE, BOB, EVE, WIRE, GOOD = "#0F9D8A", "#E8743B", "#C0392B", "#3D5A80", "#2E9E5B"
F_TITLE = ("Georgia", 24, "bold")
F_HEAD = ("Segoe UI", 12, "bold")
F_BODY = ("Segoe UI", 10)
F_SMALL = ("Segoe UI", 9)
F_MONO = ("Consolas", 11)

STEP_TEXT = [
    "Press  Next step  to begin. Pick p and g (public) and, if you like, secret keys a and b.",
    "Step 1 - Alice and Bob each choose a SECRET number. It never leaves their own device.",
    "Step 2 - Each one turns the secret into a PUBLIC key:  A = g^a mod p   and   B = g^b mod p.",
    "Step 3 - The public keys cross the open wire. Anyone listening can copy them.",
    "Step 4 - Each side mixes the key it received with its own secret:  K = B^a mod p  /  K = A^b mod p.",
    "Done - compare the two secrets below.",
]


class Card(tk.Frame):
    """A white card with a coloured header and a list of labelled value boxes."""

    def __init__(self, master, title, subtitle, color, rows):
        super().__init__(master, bg=CARD, highlightbackground=LINE, highlightthickness=1)
        head = tk.Frame(self, bg=color)
        head.pack(fill="x")
        tk.Label(head, text=title, bg=color, fg="white", font=F_HEAD).pack(side="left", padx=12, pady=8)
        tk.Label(head, text=subtitle, bg=color, fg="white", font=F_SMALL).pack(side="right", padx=12)
        self.boxes = {}
        for key, label in rows:
            tk.Label(self, text=label, bg=CARD, fg=MUTED, font=F_SMALL, anchor="w").pack(fill="x", padx=14, pady=(10, 0))
            box = tk.Label(self, text="?", bg=FIELD, fg=MUTED, font=F_MONO, anchor="w", padx=8, pady=6)
            box.pack(fill="x", padx=14, pady=(2, 0))
            self.boxes[key] = box
        tk.Frame(self, height=12, bg=CARD).pack()

    def show(self, key, text, color=INK):
        self.boxes[key].config(text=text, fg=color, bg="#E9F7F4" if color == ALICE else
                               "#FDEFE7" if color == BOB else FIELD)

    def clear(self):
        for box in self.boxes.values():
            box.config(text="?", fg=MUTED, bg=FIELD)


class App:
    def __init__(self, root):
        self.root = root
        root.title("KeyMeet - Diffie-Hellman Lab")
        root.geometry("1180x800")
        root.configure(bg=BG)
        self.step = 0
        self.v = {}
        self.busy = False
        self.cipher = ""
        self.build()
        self.load_textbook()

    # ------------------------------------------------------------ layout
    def build(self):
        r = self.root
        top = tk.Frame(r, bg=BG)
        top.pack(fill="x", padx=24, pady=(16, 4))
        tk.Label(top, text="KeyMeet", bg=BG, fg=INK, font=F_TITLE).pack(side="left")
        tk.Label(top, text="   agree on a secret key in public - Diffie-Hellman", bg=BG, fg=MUTED,
                 font=F_BODY).pack(side="left", pady=(10, 0))

        # setup bar
        bar = tk.Frame(r, bg=CARD, highlightbackground=LINE, highlightthickness=1)
        bar.pack(fill="x", padx=24, pady=8)
        self.vars = {k: tk.StringVar() for k in "pgab"}
        for key, label in (("p", "prime  p"), ("g", "generator  g"), ("a", "Alice's secret  a"), ("b", "Bob's secret  b")):
            cell = tk.Frame(bar, bg=CARD)
            cell.pack(side="left", padx=(14, 4), pady=10)
            tk.Label(cell, text=label, bg=CARD, fg=MUTED, font=F_SMALL).pack(anchor="w")
            tk.Entry(cell, textvariable=self.vars[key], width=14, font=F_MONO, relief="flat", bg=FIELD,
                     highlightthickness=1, highlightbackground=LINE).pack(ipady=4)
        for text, cmd in (("Textbook example", self.load_textbook), ("Big prime", self.load_big),
                          ("Random keys", self.random_keys)):
            tk.Button(bar, text=text, command=cmd, font=F_BODY, bg=FIELD, fg=INK, relief="flat", padx=10,
                      pady=4, activebackground=LINE).pack(side="left", padx=4, pady=(22, 10))
        self.error = tk.Label(r, text="", bg=BG, fg=EVE, font=F_SMALL, anchor="w")
        self.error.pack(fill="x", padx=26)

        # three lanes
        lanes = tk.Frame(r, bg=BG)
        lanes.pack(fill="both", expand=True, padx=24, pady=4)
        for col, w in enumerate((3, 4, 3)):
            lanes.columnconfigure(col, weight=w, uniform="lane")
        lanes.rowconfigure(0, weight=1)
        self.alice = Card(lanes, "Alice", "sender", ALICE,
                          [("a", "secret key  a"), ("A", "public key  A = g^a mod p"), ("K", "shared secret  K")])
        self.bob = Card(lanes, "Bob", "receiver", BOB,
                        [("b", "secret key  b"), ("B", "public key  B = g^b mod p"), ("K", "shared secret  K")])
        self.alice.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        self.bob.grid(row=0, column=2, sticky="nsew", padx=(8, 0))

        mid = tk.Frame(lanes, bg=CARD, highlightbackground=LINE, highlightthickness=1)
        mid.grid(row=0, column=1, sticky="nsew")
        head = tk.Frame(mid, bg=WIRE)
        head.pack(fill="x")
        tk.Label(head, text="The open wire", bg=WIRE, fg="white", font=F_HEAD).pack(side="left", padx=12, pady=8)
        tk.Label(head, text="everyone can see this", bg=WIRE, fg="white", font=F_SMALL).pack(side="right", padx=12)
        self.canvas = tk.Canvas(mid, height=170, bg=CARD, highlightthickness=0)
        self.canvas.pack(fill="x", padx=8, pady=(6, 0))
        tk.Label(mid, text="What Eve can see", bg=CARD, fg=MUTED, font=F_SMALL, anchor="w").pack(fill="x", padx=14)
        self.seen = tk.Text(mid, height=6, font=F_MONO, bg=FIELD, relief="flat", padx=8, pady=6, state="disabled",
                            fg=INK)
        self.seen.pack(fill="x", padx=14, pady=(2, 8))
        eve = tk.Frame(mid, bg=CARD)
        eve.pack(fill="x", padx=14, pady=(0, 10))
        tk.Label(eve, text="Eve:", bg=CARD, fg=EVE, font=F_HEAD).pack(side="left")
        self.eve_mode = tk.StringVar(value="off")
        for text, val in (("not there", "off"), ("listens only", "listen"), ("changes messages", "tamper")):
            tk.Radiobutton(eve, text=text, variable=self.eve_mode, value=val, bg=CARD, font=F_BODY,
                           command=self.reset, activebackground=CARD, selectcolor=CARD).pack(side="left", padx=6)
        tk.Button(eve, text="Let Eve crack it", command=self.crack, font=F_BODY, bg=EVE, fg="white", relief="flat",
                  padx=10, pady=3, activebackground="#992d22", activeforeground="white").pack(side="right")

        # controls + explanation
        ctl = tk.Frame(r, bg=BG)
        ctl.pack(fill="x", padx=24, pady=(8, 0))
        self.next_btn = tk.Button(ctl, text="Next step  ▶", command=self.next_step, font=F_HEAD, bg=INK, fg="white",
                                  relief="flat", padx=18, pady=6, activebackground="#444", activeforeground="white")
        self.next_btn.pack(side="left")
        for text, cmd in (("Run all", self.run_all), ("Reset", self.reset)):
            tk.Button(ctl, text=text, command=cmd, font=F_BODY, bg=FIELD, fg=INK, relief="flat", padx=14, pady=8,
                      activebackground=LINE).pack(side="left", padx=8)
        self.explain = tk.Label(ctl, text="", bg=BG, fg=INK, font=F_BODY, anchor="w", justify="left", wraplength=800)
        self.explain.pack(side="left", padx=14, fill="x", expand=True)
        self.verdict = tk.Label(r, text="", bg=BG, fg=MUTED, font=F_HEAD, pady=8)
        self.verdict.pack(fill="x", padx=24, pady=(6, 0))

        # message panel
        msg = tk.Frame(r, bg=CARD, highlightbackground=LINE, highlightthickness=1)
        msg.pack(fill="x", padx=24, pady=(6, 14))
        tk.Label(msg, text="Send a secret message with the shared key", bg=CARD, fg=INK, font=F_HEAD).grid(
            row=0, column=0, columnspan=3, sticky="w", padx=14, pady=(8, 2))
        self.text = tk.StringVar(value="Hello Bob, this is Alice!")
        tk.Entry(msg, textvariable=self.text, font=F_BODY, relief="flat", bg=FIELD, highlightthickness=1,
                 highlightbackground=LINE, width=46).grid(row=1, column=0, padx=14, pady=4, ipady=4, sticky="w")
        self.send_btn = tk.Button(msg, text="Encrypt and send", command=self.send, font=F_BODY, bg=ALICE, fg="white",
                                  relief="flat", padx=12, pady=3, state="disabled", activebackground="#0b7c6c",
                                  activeforeground="white")
        self.send_btn.grid(row=1, column=1, padx=4)
        self.out = {}
        for i, (key, label) in enumerate((("c", "On the wire (hex)"), ("bob", "Bob reads"), ("eve", "Eve reads"))):
            tk.Label(msg, text=label, bg=CARD, fg=MUTED, font=F_SMALL).grid(row=2, column=i, sticky="w", padx=14)
            box = tk.Label(msg, text="-", bg=FIELD, fg=MUTED, font=F_SMALL, anchor="w", padx=8, pady=5,
                           width=44 if i == 0 else 30, wraplength=330 if i == 0 else 230, justify="left")
            box.grid(row=3, column=i, sticky="w", padx=(14, 0), pady=(0, 10))
            self.out[key] = box
        tk.Label(msg, text="Demo cipher only (SHA-256 keystream). Real systems use AES with the shared key.",
                 bg=CARD, fg=MUTED, font=F_SMALL).grid(row=4, column=0, columnspan=3, sticky="w", padx=14, pady=(0, 8))
        self.draw_wire()

    # ------------------------------------------------------------ wire drawing
    def draw_wire(self):
        c = self.canvas
        c.delete("all")
        c.update_idletasks()
        w = max(c.winfo_width(), 380)
        self.xa, self.xb, self.xm, self.ym = 46, w - 46, w // 2, 98
        c.create_line(self.xa, self.ym, self.xb, self.ym, fill=WIRE, width=4)
        for x, col, name in ((self.xa, ALICE, "Alice"), (self.xb, BOB, "Bob")):
            c.create_oval(x - 26, self.ym - 26, x + 26, self.ym + 26, fill=col, outline="")
            c.create_text(x, self.ym, text=name, fill="white", font=F_SMALL)
        if self.eve_mode.get() != "off":
            c.create_line(self.xm, self.ym, self.xm, 42, fill=EVE, dash=(3, 3), width=2)
            c.create_oval(self.xm - 24, 8, self.xm + 24, 56, fill=EVE, outline="")
            c.create_text(self.xm, 32, text="Eve", fill="white", font=F_SMALL)

    def fly(self, x0, x1, y, text, color, done=None, frames=22):
        tag = f"pkt{time.time_ns()}"
        c = self.canvas
        c.create_rectangle(x0 - 34, y - 12, x0 + 34, y + 12, fill=color, outline="", tags=tag)
        c.create_text(x0, y, text=text, fill="white", font=F_SMALL, tags=tag)
        dx = (x1 - x0) / frames

        def tick(n=0):
            if n < frames:
                c.move(tag, dx, 0)
                self.root.after(16, tick, n + 1)
            else:
                c.delete(tag)
                if done:
                    done()
        tick()

    def send_public_keys(self, then):
        v, tamper = self.v, self.eve_mode.get() == "tamper"
        ya, yb = self.ym - 20, self.ym + 20
        left = {"n": 0}

        def arrived():
            left["n"] += 1
            if left["n"] == 2:
                then()

        def one(x0, x1, y, shown, color):
            if not tamper:
                self.fly(x0, x1, y, shown, color, arrived)
                return
            # tampering: packet stops at Eve, is swapped for E, then continues
            def second():
                self.fly(self.xm, x1, y, f"E={v['E']}"[:10], EVE, arrived)
            self.fly(x0, self.xm, y, shown, color, second)

        one(self.xa, self.xb, ya, f"A={v['A']}"[:10], ALICE)
        one(self.xb, self.xa, yb, f"B={v['B']}"[:10], BOB)

    # ------------------------------------------------------------ inputs
    def load_textbook(self):
        for k, val in zip("pgab", ("23", "5", "6", "15")):
            self.vars[k].set(val)
        self.reset()

    def load_big(self):
        self.vars["p"].set(str(dc.BIG_P))
        self.vars["g"].set(str(dc.BIG_G))
        self.random_keys()

    def random_keys(self):
        try:
            p = int(self.vars["p"].get())
            self.vars["a"].set(str(dc.random_key(p)))
            self.vars["b"].set(str(dc.random_key(p)))
        except ValueError:
            self.error.config(text="Enter a valid prime p first.")
            return
        self.reset()

    def read_inputs(self):
        try:
            p = int(self.vars["p"].get())
            if not 5 <= p <= dc.MAX_P or not dc.is_prime(p):
                raise ValueError(f"{p} is not a usable prime (use a prime from 5 to {dc.MAX_P:,}).")
            g_text = self.vars["g"].get().strip()
            g = int(g_text) if g_text else dc.find_generator(p)      # blank g = pick one for me
            a_text, b_text = self.vars["a"].get().strip(), self.vars["b"].get().strip()
            a = int(a_text) if a_text else dc.random_key(p)          # blank key = random
            b = int(b_text) if b_text else dc.random_key(p)
            eve = dc.random_key(p) if self.eve_mode.get() == "tamper" else None
            self.v = dc.run(p, g, a, b, eve)
        except ValueError as err:
            text = str(err)
            if "invalid literal" in text:
                text = "Please enter whole numbers (no letters or spaces)."
            self.error.config(text="  " + text)
            return False
        for k, key in (("p", "p"), ("g", "g"), ("a", "a"), ("b", "b")):
            self.vars[k].set(str(self.v[key]))
        self.error.config(text="")
        return True

    # ------------------------------------------------------------ steps
    def set_seen(self, lines):
        self.seen.config(state="normal")
        self.seen.delete("1.0", "end")
        self.seen.insert("end", "\n".join(lines))
        self.seen.config(state="disabled")

    def reset(self):
        self.step, self.busy, self.v = 0, False, {}
        self.alice.clear()
        self.bob.clear()
        self.draw_wire()
        self.set_seen(["(nothing sent yet)"])
        self.explain.config(text=STEP_TEXT[0])
        self.verdict.config(text="", bg=BG)
        self.next_btn.config(state="normal", text="Next step  ▶")
        self.send_btn.config(state="disabled")
        for box in self.out.values():
            box.config(text="-", fg=MUTED)

    def next_step(self):
        if self.busy or self.step >= 4:
            return
        v = self.v
        if self.step == 0:
            if not self.read_inputs():
                return
            v = self.v
            self.set_seen([f"p = {v['p']}", f"g = {v['g']}"])
            self.alice.show("a", str(v["a"]), ALICE)
            self.bob.show("b", str(v["b"]), BOB)
            self.step = 1
        elif self.step == 1:
            self.alice.show("A", str(v["A"]), ALICE)
            self.bob.show("B", str(v["B"]), BOB)
            self.step = 2
        elif self.step == 2:
            self.busy = True
            self.next_btn.config(state="disabled")
            self.step = 3
            lines = [f"p = {v['p']}", f"g = {v['g']}", f"A = {v['A']}   (Alice -> Bob)",
                     f"B = {v['B']}   (Bob -> Alice)"]
            if self.eve_mode.get() == "tamper":
                lines.append(f"Eve swaps both for E = {v['E']}")
            self.explain.config(text=STEP_TEXT[3])

            def landed():
                self.busy = False
                self.set_seen(lines)
                self.next_btn.config(state="normal")
            self.send_public_keys(landed)
            return
        elif self.step == 3:
            self.alice.show("K", str(v["alice_K"]), ALICE)
            self.bob.show("K", str(v["bob_K"]), BOB)
            self.step = 4
            self.finish()
            return
        self.explain.config(text=STEP_TEXT[self.step])

    def finish(self):
        v = self.v
        self.explain.config(text=STEP_TEXT[5])
        if v["same"]:
            self.verdict.config(text=f"✔  Same secret ({v['alice_K']}).  Eve knows p, g, A and B but not a, b or K.",
                                bg="#E5F5EA", fg=GOOD)
        else:
            self.verdict.config(text="✘  Different secrets!  Eve is in the middle and shares a secret with each of them.",
                                bg="#FBE6E3", fg=EVE)
        self.next_btn.config(state="disabled", text="Finished")
        self.send_btn.config(state="normal")

    def run_all(self):
        if self.step >= 4:
            self.reset()

        def go():
            if self.step >= 4:
                return
            if self.busy:
                self.root.after(150, go)
                return
            self.next_step()
            self.root.after(900, go)
        go()

    # ------------------------------------------------------------ message + Eve
    def send(self):
        v, text = self.v, self.text.get()
        cipher = dc.encrypt(text, v["alice_K"])
        self.out["c"].config(text=cipher, fg=INK)
        mode = self.eve_mode.get()
        if mode == "tamper":
            seen = dc.decrypt(cipher, v["eve_with_alice"])
            relayed = dc.encrypt(seen, v["eve_with_bob"])
            self.out["bob"].config(text=dc.decrypt(relayed, v["bob_K"]) + "   (Eve passed it on)", fg=INK)
            self.out["eve"].config(text=seen + "   <- readable!", fg=EVE)
        else:
            self.out["bob"].config(text=dc.decrypt(cipher, v["bob_K"]), fg=GOOD)
            if mode == "listen":
                guess = dc.decrypt(cipher, dc.random_key(v["p"]))
                self.out["eve"].config(text=guess + "   <- gibberish", fg=EVE)
            else:
                self.out["eve"].config(text="-", fg=MUTED)

    def crack(self):
        if self.step < 3:
            self.explain.config(text="Run the exchange until the public keys have crossed the wire (step 3), "
                                     "then Eve has something to attack.")
            return
        v = self.v
        p, g, A, B = v["p"], v["g"], v["A"], v["B"]
        t = time.perf_counter()
        found = dc.crack(g, A, p, max_tries=3_000_000)
        dt = time.perf_counter() - t
        if found is not None:
            k = pow(B, found, p)
            msg = (f"Eve tried a = 1, 2, 3 ... and found Alice's secret a = {found} in {dt:.3f} s. "
                   f"She computes K = B^a mod p = {k}. Too small a prime = no security!")
        else:
            rate = 3_000_000 / dt
            years = p / rate / (3600 * 24 * 365)
            msg = (f"Eve tried 3,000,000 values of a ({dt:.1f} s) and did not find it. "
                   f"Trying all {p:,} would take her about {max(years, 0.0001):.3g} years here. "
                   f"Real systems use 2048-bit primes - utterly out of reach.")
            if p < 10 ** 10:
                msg += f" (This prime is still small: she would finish in about {p / rate / 60:.1f} minutes.)"
        self.explain.config(text=msg)


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
