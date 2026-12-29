# Password Strength Analyzer

The passwords we make are not as strong as we think they are. This is a learning tool that shows how a password would actually be cracked, and why that matters.

![The original desktop app rating Password1234! as Very Strong](original-app.png)

*Where it started: the first version, a Python desktop app, rated `Password1234!` "Very Strong".*

**Try it: [daymon-wu.com/password-analyzer](https://www.daymon-wu.com/password-analyzer/)**

## Why the first version was wrong

It gave points for length and character types. That misses how people really build passwords.

| Password | First version | This version |
| --- | --- | --- |
| `Password1234!` | Very strong | Very weak |
| `P@ssw0rd` | Strong | Very weak |
| `Summer2024!` | Strong | Very weak |
| `correct horse battery staple` | Moderate | Very strong |

## How it works

1. Every part of the password is compared with leaked passwords, words, names, dates, sequences, keyboard paths and repeats.
2. Each match gets a cost in bits. One extra bit means twice as many guesses.
3. Dynamic programming finds the cheapest way to build the whole password, because that is the route a cracker would take.
4. The total is turned into a time for four kinds of attack, from a stolen database of fast hashes to a login page with a rate limit.

## Privacy

The analysis runs in the browser. The password is not sent, saved or logged, and the page's security policy blocks scripts from making network requests.

## Limits

- Attack speeds are round assumptions, so read the times as orders of magnitude.
- It does not check breach databases.
- The word lists are mostly English, so passwords in other languages can score too high.

## Run it

Open `index.html` in a browser. There is nothing to install or build.

Run the tests with [Node.js](https://nodejs.org/) 20 or newer:

```sh
node --test
```

## Built with

- HTML, CSS and JavaScript, with no framework or build step
- Python and tkinter for the first version
- Node.js for the tests
- Cloudflare Pages for hosting

## Files

| File | What it is |
| --- | --- |
| `index.html` | The page |
| `engine.js` | The scoring engine |
| `words.js` | Ranked word lists |
| `test/` | Tests for the engine |
| `original/` | The first version, in Python and tkinter |

## Credits

The word lists come from [zxcvbn-ts](https://github.com/zxcvbn-ts/zxcvbn), under the MIT licence in `THIRD-PARTY-LICENSES.txt`. The scoring engine is separate from it.
