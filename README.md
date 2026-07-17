# QuikPoll

A real-time polling app — create a poll, share the link, watch votes come in live. Built this to actually understand how WebSockets, race conditions, and auth work under the hood instead of just reading about them.



## What it does
<img width="1917" height="872" alt="image" src="https://github.com/user-attachments/assets/7cd6101b-01e0-418f-a999-5d3898171971" />

- Create a poll, get a shareable link
- Anyone who opens it and logs in can vote
- Results update instantly for everyone watching — no refresh needed
- Can't vote twice, can't lose votes if two people click at the same time
- You can see and delete your own polls, nobody else's
  

## Stack

Node, Express, Socket.io, Postgres (Supabase), JWT + bcrypt for auth. Frontend is plain HTML/CSS/JS — no framework yet, might rebuild in React later.

## Running it locally

```bash
npm install
```

Copy `.env.example` to `.env` and fill in your own Postgres connection string and a random JWT secret.

Run `schema.sql` against your database, then:

```bash
node index.js
```

Goes to `localhost:3000`.


## The part I actually spent time thinking about

Two things in here that weren't obvious when I started:

**Duplicate votes.** First instinct is to just disable the vote button after someone votes. That does nothing — refresh the page, clear localStorage, vote again. Real fix is a `UNIQUE(poll_id, voter_id)` constraint on the votes table, so the database itself rejects a second vote, not the frontend. Client-side checks are just UX politeness, not actual enforcement.

**Two people voting at the same exact millisecond.** If you read the current count, add 1, and write it back — two simultaneous votes can both read "5" and both write "6," and one vote just disappears. Fixed by doing the increment as a single SQL statement (`vote_count = vote_count + 1`) instead of read-then-write in JS. Postgres handles the atomicity, not my code.

Also added JWT auth so voting requires a real account rather than trusting whatever ID the browser sends — closes the incognito-mode loophole that anonymous voting has.

## What's not done

<img width="1917" height="872" alt="image" src="https://github.com/user-attachments/assets/aafbec4c-39c0-466d-bb65-b159a4e83e7e" />

- No email verification on signup, so technically someone could make multiple accounts to vote more than once. Would need OTP/email verification to fully close that.
- No poll editing, only delete.
- Frontend is plain JS, not React — works fine, just not what I'd use for something bigger.

## Screenshots

