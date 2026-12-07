# NEXO

NEXO is a community chat app in progress.

## Supabase setup

1. Create a Supabase project on the Free plan.
2. Open **SQL Editor**.
3. Open `supabase/schema.sql` in this GitHub repository, copy all its contents, paste into SQL Editor, and run it.
4. Open **Project Settings → API**. Copy the **Project URL** and **publishable key** (or legacy anon key).
5. Open `config.js` in this repository and replace the two `YOUR_...` placeholders with those values.
6. Never use a `service_role` or secret key in browser code or share it in chat.

## Working after configuration

- Email sign-up and sign-in.
- Create servers with a default general text channel and a Lounge voice-channel placeholder.
- Join servers using an invite code.
- Create text channels (server admins/owners).
- Send and receive shared text messages in real time.
- Database access is restricted with Row Level Security.

## Still to build

- Friends, friend requests, and direct messages UI.
- Real voice and video calls (WebRTC signaling and media).
- File uploads, notifications, moderation, and profile settings.

## Hosting and free limits

GitHub Pages can host the static website. Supabase's Free plan provides the backend within its published quotas and limits; it is not unlimited.
