# kronborg.ai

The files of https://kronborg.ai, served as they are: no build step.

Publishing: a push to `main` is live within five minutes. The hosting account keeps a clone of this
repository, and a scheduled job there pulls `main` and copies the files into the site's folder.
`README.md` is not copied.

To look at a change before pushing: `python3 -m http.server` in this folder, then open http://localhost:8000.

The product is at https://github.com/itguruhaseeb/kronborg.
