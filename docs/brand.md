# Brand

## Name

**Kronborg**, said "KRON-borg". Written with a capital K in text and in lower case as a command, a package or an address: `kronborg serve`.

Kronborg Castle stands at Helsingør in Denmark, at the narrowest point of the Sound between the North Sea and the Baltic. From 1429 to 1857, ships passing through stopped there to declare their cargo and pay the Sound Toll. Three things about that toll are the design of this gateway:

| At the Sound | In the gateway |
|---|---|
| Every ship passed one narrow point. | Every call an agent makes, to a tool or to a model, passes one gate. |
| The captain declared the value of his own cargo, and the Crown kept the right to buy the cargo at that price. A declaration was a claim the captain could be held to. | An API declares what each operation does with [`x-effect`](../standards/operation-effects.md). A declaration can make the gateway more careful at once, and less careful only after a reviewer accepts it. |
| The registers recorded each passage. About 1.8 million entries from 1497 to 1857 survive. | The audit log records each call, a tool call with the [digest](../standards/tool-definition-digest.md) of the definition the agent had read, and shows what one agent did in one piece of work as one run. |

Kronborg is also the Elsinore of *Hamlet*. That is a coincidence we do not use.

## What we say

| | |
|---|---|
| Motto | Nothing passes undeclared. |
| In one line | One gateway for what your agents think with and what they act on. Where the line stands by itself, as on the banner and the link card, it says "AI agents". |
| In one paragraph | Kronborg is a self-hosted gateway between AI agents and the systems they use: your organization's APIs and the models the agents call. Every model request and every tool call passes the same gate. Each agent has an owner, a person can approve or stop what it does, and one page shows what happened. |
| For tools, in one line | Turn your organization's APIs into governed MCP servers. |
| The method | Declare, pin, prove. |

We do not say that Kronborg carries agent-to-agent traffic, that it stops prompt injection, or that it makes anyone compliant. It does none of these.

## How we write

- Plain words and whole sentences. Say what the gateway does, then what it does not do.
- Numbers come with how they were measured. A claim without a test or a source is left out.
- The words of the product stay literal: review, risk, declared effect, digest, audit log. The toll, the castle and the register belong to the name's story and to illustrations, not to buttons and error messages.
- No superlatives about ourselves. Other projects are named with what they are good at.

## Logo

The mark is a crown over a gate. The gap between them is the Sound: the one place everything passes through.

| File | Use |
|---|---|
| [`brand/mark.svg`](brand/mark.svg) | The mark on its ink tile. App icon, favicon, avatar. |
| [`brand/mark-light.svg`](brand/mark-light.svg), [`brand/mark-dark.svg`](brand/mark-dark.svg) | The mark without a tile, for light and dark backgrounds. |
| [`brand/mark-one-colour.svg`](brand/mark-one-colour.svg) | One colour, taken from the surrounding text. For print and stamps. |
| [`brand/lockup-light.svg`](brand/lockup-light.svg), [`brand/lockup-dark.svg`](brand/lockup-dark.svg) | Mark and name together. The name is drawn as outlines, so no font is needed. |
| [`brand/hero.png`](brand/hero.png) | Banner at the top of the README. |
| [`brand/social-preview.png`](brand/social-preview.png) | 1280 by 640, for the repository's social preview and link cards. |

Both pictures are drawn from a page beside them, [`brand/hero.html`](brand/hero.html) and [`brand/social-preview.html`](brand/social-preview.html), with `make brand`. Change the page, not the picture.

Keep clear space of half the mark's height around the mark or the lockup. Do not show the mark smaller than 16 pixels. Do not redraw it, recolour it outside the palette, tilt it, or set the name in another typeface next to it.

## Colour

| Name | Value | Where it comes from | Use |
|---|---|---|---|
| Ink | `#0e1b2c` | The Sound at night | Dark backgrounds, the tile of the mark, text on light pages |
| Verdigris | `#5fcab6` on dark, `#0f6e64` on light | The castle's copper roofs | The accent: links, the selected item, the main button, the gate in the mark |
| Sandstone | `#eadfc8` | The castle's walls | The crown in the mark, headings on ink |
| Copper | `#b8782f` | The roofs before they turned green | The crown on light backgrounds. Decoration only |
| Paper | `#f6f4ef` | The pages of the registers | Light page background |

Text in ink on paper and on white, and verdigris `#0f6e64` on white, all have a contrast ratio above 4.5 to 1. So do the dark-mode pairs. The console's tokens are in [`console/src/style.css`](../console/src/style.css).

The colours for risk and status (read, write, destructive, good, warning, bad) are not brand colours. They keep their meaning everywhere and always come with a word or an icon.

## Type

| Role | Typeface |
|---|---|
| Name, headings, the motto | [Fraunces](https://github.com/undercasetype/Fraunces) SemiBold, under the SIL Open Font License. The console carries its own copy with the licence. |
| Text and controls | The system's interface typeface |
| Code, names of tools, digests | The system's monospaced typeface |

## Using the name

The code is free software under the [AGPL](../LICENSE). The name and the mark identify this project and the releases its maintainers publish. If you distribute a changed version, give it another name and say that it is based on Kronborg.
