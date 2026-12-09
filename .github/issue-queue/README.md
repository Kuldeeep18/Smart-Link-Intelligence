# Issue queue

The **Issue Publisher** workflow (`.github/workflows/issue-publisher.yml`) publishes the next
2 files from this folder as GitHub issues every 3 days, in filename order.

## Adding an issue

Create `NN-short-slug.md` (for example `14-add-qr-codes.md`):

```markdown
---
title: Add QR code download for short links
labels: [wocs, level 1, enhancement, good first issue]
---
### Description
...

### Relevant Files
- `routes/links.py` (lines `10-40`)

### Task
1. ...

### Expected Outcome
- [ ] ...

### Difficulty
`level 1` (Beginner-friendly — ...)
```

- Labels that don't exist in the repo are dropped with a warning.
- Each published issue gets a hidden `<!-- issue-queue:<filename> -->` marker, so a file is never published twice. You don't need to delete published files, but you can.
- To hold a draft back, start its filename with `_` (for example `_draft-idea.md`).
- When the queue runs out, the workflow opens a reminder issue assigned to the maintainer.

## Running it by hand

**Actions → Issue Publisher → Run workflow**, with **force** checked to publish right away or **dry run** to preview.
Change the interval or batch size with `ISSUE_INTERVAL_DAYS` / `ISSUES_PER_RUN` in the workflow file.
