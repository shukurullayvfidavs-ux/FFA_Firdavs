# Firdavs_Fudbol_Arena — Football Analytics Platform

A full-stack football analytics, probabilistic prediction, live match telemetry, and world football history platform built with React, TypeScript, Tailwind CSS v4, Motion, Recharts, Express, and `@google/genai`.

## Features

- **Server-Side Authentication**: Protected access gate (`scrypt` hashed default passcode verification + HMAC-SHA256 signed Bearer session tokens guarding all `/api/*` data endpoints).
- **Trilingual Localization**: Instant zero-refresh switching across **Uzbek (`uz`, default)**, **Russian (`ru`)**, and **English (`en`)**.
- **Dark & Light Themes**: Cosmic obsidian-navy & electric-violet dark interface plus crisp daylight mode.
- **12 Core Analytics Modules**:
  1. **Dashboard**: Spotlight fixture card, real backtest KPI sparklines, live league standings, today's fixtures in `Asia/Tashkent` (`UTC+5`), and live Google News RSS headlines.
  2. **All Matches**: Past, today, tomorrow, and upcoming 7-day official fixtures with calendar picker, league filter, and favorite club filters.
  3. **Live Matches**: Real-time 25s polled scores, events (goals, yellow/red cards, substitutions), and boxscore statistics.
  4. **Match Predictions**: Home/Draw/Away probability rings summing strictly to 100%, Poisson exact scorelines, expected goals (`xG`), Over/Under 2.5, BTTS, corners, cards, offsides, possession, shots, interactive tactical pitch map, H2H, and server-side Gemini AI explanations.
  5. **Team Analysis**: Club profile with last 5 form dots, last 10 & upcoming matches, Recharts goal comparison, home vs away performance splits, squad statistics, and reported injuries.
  6. **Match Comparison**: Dual-club Recharts RadarChart and BarChart comparison with AI summary.
  7. **Player Statistics**: Live top scorers and assist leaders across major leagues.
  8. **Football News**: Live Google News RSS headlines with category filtering and original source links.
  9. **Leagues & Competitions**: Standings tables and schedules across Premier League, LaLiga, Serie A, Bundesliga, Ligue 1, Champions League, and Europa League.
  10. **Football History (`Tarix`)**: FIFA World Cup winners, UEFA Champions League titles, and global/European/Uzbekistan football records.
  11. **Statistics & Backtesting**: Empirical retrospective backtest across recently completed official matches (accuracy %, Brier score, calibration bar chart).
  12. **Settings**: Language, theme, favorites management, cache refresh, and provider diagnostics.

## Environment Configuration

Copy `.env.example` to `.env` and configure variables as needed:

```bash
GEMINI_API_KEY=your_gemini_api_key
APP_URL=http://localhost:3000
APP_ACCESS_PASSCODE=
```

If `APP_ACCESS_PASSCODE` is left empty, the server verifies the default arena access passcode (`rahmat`) via `scrypt`.

## Installation & Running

```bash
npm install
npm run dev
```

For production builds:

```bash
npm run build
npm start
```
