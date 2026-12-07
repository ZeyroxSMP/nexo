# NEXO

NEXO is being upgraded from a static preview into a real community chat app.

## Backend setup (Supabase free tier)

1. Create a project at https://supabase.com/ (the free tier has usage limits).
2. Open **SQL Editor** in the Supabase dashboard.
3. Open `supabase/schema.sql` in this repository, copy all of it, paste it into SQL Editor, and run it.
4. In Supabase, open **Project Settings → API** and copy the **Project URL** and the **publishable/anon key**.
5. Never put a `service_role` or secret key in browser code, GitHub, or chat. The frontend must use only the public publishable/anon key with the included Row Level Security policies.

## What the database foundation provides

- User profiles created at sign-up.
- Server records, membership, and invite codes.
- Default text and voice channels when a server is created.
- Server join by invite code.
- Text messages with access restricted to server members.
- Friend request and direct-message tables.
- Realtime publication for server messages and memberships.
- Row Level Security policies.

## Current limitations

The current `index.html` is still the browser-only preview. The Supabase schema is the backend foundation, but the website frontend has not yet been connected to it. Do not expect login, shared messages, or server invites to work until that frontend integration is completed.

Voice/video calls require a separate WebRTC signaling and media implementation. They are not enabled by the database schema alone.

## Hosting

GitHub Pages can host the static frontend. Supabase can provide authentication, database access, and realtime events on its free tier subject to its current quotas and policies.
