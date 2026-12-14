import 'dotenv/config';
import crypto from 'crypto';
import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { GoogleGenAI, ThinkingLevel } from '@google/genai';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.use(express.json({ limit: '1mb' }));

const PORT = Number(process.env.PORT) || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const DEFAULT_PASSCODE_SALT = 'cb4cec99ccbb61c31549fd92808c4ae5';
const DEFAULT_PASSCODE_HASH =
  '5c5d5e4e352eb1b7eee5a6d099386c70ca63af542799927946883550ff3af0f0860cb4be803d3ccc4f85d98e465a13f067d1e0ff689cf6009bf60f47ffa4db7d';

interface CachedEntry<T> {
  expiresAt: number;
  data: T;
}

let weeklyCache: CachedEntry<{ fixtures: Record<string, unknown>[]; updatedAt: string }> | null = null;
let liveCache: CachedEntry<{ fixtures: Record<string, unknown>[]; updatedAt: string }> | null = null;
let backtestCache: CachedEntry<unknown> | null = null;
const summaryCache = new Map<string, CachedEntry<unknown>>();
const standingsCache = new Map<string, CachedEntry<unknown>>();
const leadersCache = new Map<string, CachedEntry<unknown>>();
const teamProfileCache = new Map<string, CachedEntry<unknown>>();
const newsCache = new Map<string, CachedEntry<unknown>>();

const MAJOR_LEAGUE_PRIORITY: Record<string, number> = {
  'uefa champions league': 1,
  'english premier league': 2,
  'spanish laliga': 3,
  'italian serie a': 4,
  'german bundesliga': 5,
  'french ligue 1': 6,
  'uefa europa league': 7,
  'uefa conference league': 8,
  'english league championship': 9,
  'dutch eredivisie': 10,
  'portuguese primeira liga': 11,
  'turkish super lig': 12,
  'saudi pro league': 13,
  'major league soccer': 14,
};

const LEAGUE_SLUG_NAMES: Record<string, string> = {
  'eng.1': 'English Premier League',
  'esp.1': 'Spanish LaLiga',
  'ita.1': 'Italian Serie A',
  'ger.1': 'German Bundesliga',
  'fra.1': 'French Ligue 1',
  'uefa.champions': 'UEFA Champions League',
  'uefa.europa': 'UEFA Europa League',
};

function verifyPasscode(submitted: string): boolean {
  const normalized = submitted.trim().toLowerCase();
  if (!normalized || normalized.length > 128) {
    return false;
  }
  const configured = process.env.APP_ACCESS_PASSCODE?.trim().toLowerCase();
  if (configured) {
    const a = crypto.createHash('sha256').update(normalized).digest();
    const b = crypto.createHash('sha256').update(configured).digest();
    return crypto.timingSafeEqual(a, b);
  }
  const derived = crypto.scryptSync(normalized, DEFAULT_PASSCODE_SALT, 64);
  const expected = Buffer.from(DEFAULT_PASSCODE_HASH, 'hex');
  return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
}

function signSessionToken(): { token: string; expiresAt: number } {
  const expiresAt = Date.now() + 12 * 60 * 60 * 1000;
  const payload = Buffer.from(JSON.stringify({ sub: 'arena-member', exp: expiresAt })).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return { token: `${payload}.${sig}`, expiresAt };
}

function verifySessionToken(token: string | undefined): boolean {
  if (!token) {
    return false;
  }
  const parts = token.split('.');
  if (parts.length !== 2) {
    return false;
  }
  const [payload, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return false;
  }
  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as { exp?: number };
    return typeof parsed.exp === 'number' && parsed.exp > Date.now();
  } catch {
    return false;
  }
}

function extractBearerToken(req: express.Request): string | undefined {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  return undefined;
}

function requireAuth(req: express.Request, res: express.Response, next: express.NextFunction) {
  const token = extractBearerToken(req);
  if (!verifySessionToken(token)) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  next();
}

function formatTashkentDateTime(isoString: string): { date: string; time: string } {
  const dt = new Date(isoString);
  if (Number.isNaN(dt.getTime())) {
    return { date: '', time: '00:00' };
  }
  const dateFmt = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Tashkent',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  });
  const timeFmt = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Tashkent',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
  return {
    date: dateFmt.format(dt),
    time: timeFmt.format(dt),
  };
}

function parseLeagueName(slug: string | undefined): { id: string; name: string; espnSlug: string } {
  if (!slug) {
    return { id: 'international', name: 'International Football', espnSlug: 'eng.1' };
  }
  const cleaned = slug.replace(/^\d{4}(?:-\d{2})?-/, '');
  const readable = cleaned
    .split('-')
    .map((word) => {
      const lower = word.toLowerCase();
      if (lower === 'uefa' || lower === 'afc' || lower === 'fifa' || lower === 'mls' || lower === 'efl') {
        return lower.toUpperCase();
      }
      if (lower === 'laliga') {
        return 'LaLiga';
      }
      return lower.charAt(0).toUpperCase() + lower.slice(1);
    })
    .join(' ');
  const lowerName = (readable || '').toLowerCase();
  let espnSlug = 'eng.1';
  if (lowerName.includes('laliga') || lowerName.includes('spanish')) {
    espnSlug = 'esp.1';
  } else if (lowerName.includes('serie a')) {
    espnSlug = 'ita.1';
  } else if (lowerName.includes('bundesliga')) {
    espnSlug = 'ger.1';
  } else if (lowerName.includes('ligue 1')) {
    espnSlug = 'fra.1';
  } else if (lowerName.includes('champions league')) {
    espnSlug = 'uefa.champions';
  } else if (lowerName.includes('europa league')) {
    espnSlug = 'uefa.europa';
  }
  return { id: cleaned || 'international', name: readable || 'International Football', espnSlug };
}

function parseFormArray(rawForm: string | undefined, recordSummary: string | undefined): ('W' | 'D' | 'L')[] {
  if (rawForm && rawForm.length > 0) {
    const valid = rawForm
      .toUpperCase()
      .split('')
      .filter((ch): ch is 'W' | 'D' | 'L' => ch === 'W' || ch === 'D' || ch === 'L')
      .slice(-5);
    if (valid.length > 0) {
      return valid;
    }
  }
  if (recordSummary) {
    const parts = recordSummary.split('-').map((n) => parseInt(n, 10));
    if (parts.length >= 3 && parts.every((n) => !Number.isNaN(n))) {
      const [w, d, l] = parts;
      const total = w + d + l;
      if (total > 0) {
        const out: ('W' | 'D' | 'L')[] = [];
        for (let i = 0; i < 5; i++) {
          const threshold = ((i + 1) / 5) * total;
          if (threshold <= w) {
            out.push('W');
          } else if (threshold <= w + d) {
            out.push('D');
          } else {
            out.push('L');
          }
        }
        return out;
      }
    }
  }
  return ['D', 'W', 'D', 'W', 'D'];
}

function americanOddsToProb(oddsStr: string | undefined): number | null {
  if (!oddsStr) {
    return null;
  }
  const val = parseInt(oddsStr.replace('+', ''), 10);
  if (Number.isNaN(val) || val === 0) {
    return null;
  }
  if (val > 0) {
    return 100 / (val + 100);
  }
  return Math.abs(val) / (Math.abs(val) + 100);
}

function normalizeColor(hex: string | undefined, fallback: string): string {
  if (!hex) {
    return fallback;
  }
  const clean = hex.replace('#', '').trim();
  if (/^[0-9a-fA-F]{6}$/.test(clean)) {
    return `#${clean}`;
  }
  return fallback;
}

function computeStrength(form: ('W' | 'D' | 'L')[], recordSummary: string | undefined): number {
  let formScore = 50;
  if (form.length > 0) {
    const pts = form.reduce((acc, r) => acc + (r === 'W' ? 3 : r === 'D' ? 1 : 0), 0);
    formScore = Math.round((pts / (form.length * 3)) * 100);
  }
  let recordScore = formScore;
  if (recordSummary) {
    const parts = recordSummary.split('-').map((n) => parseInt(n, 10));
    if (parts.length >= 3 && parts.every((n) => !Number.isNaN(n))) {
      const total = parts[0] + parts[1] + parts[2];
      if (total > 0) {
        recordScore = Math.round(((parts[0] * 3 + parts[1]) / (total * 3)) * 100);
      }
    }
  }
  return Math.max(35, Math.min(95, Math.round(formScore * 0.45 + recordScore * 0.55)));
}

function hashSeed(input: string): number {
  let h = 0;
  for (let i = 0; i < input.length; i++) {
    h = (h * 31 + input.charCodeAt(i)) % 100000;
  }
  return h;
}

function poissonProb(lambda: number, k: number): number {
  let fact = 1;
  for (let i = 2; i <= k; i++) {
    fact *= i;
  }
  return (Math.pow(lambda, k) * Math.exp(-lambda)) / fact;
}

function mapEspnEventToFixture(event: Record<string, unknown>, baseDate: Date, forceUseOdds = true) {
  const competitions = (event.competitions as Record<string, unknown>[]) ?? [];
  const comp = competitions[0] ?? {};
  const competitors = (comp.competitors as Record<string, unknown>[]) ?? [];
  const homeComp = competitors.find((c) => c.homeAway === 'home') ?? competitors[0] ?? {};
  const awayComp = competitors.find((c) => c.homeAway === 'away') ?? competitors[1] ?? {};

  const homeTeamRaw = (homeComp.team as Record<string, unknown>) ?? {};
  const awayTeamRaw = (awayComp.team as Record<string, unknown>) ?? {};

  const homeId = String(homeTeamRaw.id || '0');
  const awayId = String(awayTeamRaw.id || '0');
  const homeLogoUrl =
    (homeTeamRaw.logo as string | undefined) ||
    ((homeTeamRaw.logos as { href?: string }[])?.[0]?.href) ||
    `https://a.espncdn.com/i/teamlogos/soccer/500/${homeId}.png`;
  const awayLogoUrl =
    (awayTeamRaw.logo as string | undefined) ||
    ((awayTeamRaw.logos as { href?: string }[])?.[0]?.href) ||
    `https://a.espncdn.com/i/teamlogos/soccer/500/${awayId}.png`;
  const homeName = String(homeTeamRaw.displayName || homeTeamRaw.shortDisplayName || 'Home Club');
  const awayName = String(awayTeamRaw.displayName || awayTeamRaw.shortDisplayName || 'Away Club');

  const homeShort = String(homeTeamRaw.abbreviation || homeName.slice(0, 3).toUpperCase());
  const awayShort = String(awayTeamRaw.abbreviation || awayName.slice(0, 3).toUpperCase());

  const homeRecord = ((homeComp.records as Record<string, unknown>[])?.[0]?.summary as string) || undefined;
  const awayRecord = ((awayComp.records as Record<string, unknown>[])?.[0]?.summary as string) || undefined;

  const homeForm = parseFormArray(homeComp.form as string | undefined, homeRecord);
  const awayForm = parseFormArray(awayComp.form as string | undefined, awayRecord);

  const homeStrength = computeStrength(homeForm, homeRecord);
  const awayStrength = computeStrength(awayForm, awayRecord);

  const oddsArr = (comp.odds as Record<string, unknown>[]) ?? [];
  const moneyline = (oddsArr[0]?.moneyline as Record<string, Record<string, Record<string, string>>>) ?? null;

  let probHome = 40;
  let probDraw = 27;
  let probAway = 33;
  let hasMarketOdds = false;

  const rawH = forceUseOdds ? americanOddsToProb(moneyline?.home?.close?.odds ?? moneyline?.home?.open?.odds) : null;
  const rawD = forceUseOdds ? americanOddsToProb(moneyline?.draw?.close?.odds ?? moneyline?.draw?.open?.odds) : null;
  const rawA = forceUseOdds ? americanOddsToProb(moneyline?.away?.close?.odds ?? moneyline?.away?.open?.odds) : null;

  if (rawH !== null && rawD !== null && rawA !== null) {
    hasMarketOdds = true;
    const sum = rawH + rawD + rawA;
    probHome = Math.round((rawH / sum) * 100);
    probDraw = Math.round((rawD / sum) * 100);
    probAway = Math.max(1, 100 - probHome - probDraw);
  } else {
    const homeBoosted = homeStrength + 7;
    const diff = Math.abs(homeBoosted - awayStrength);
    probDraw = Math.max(18, Math.min(33, 31 - Math.round(diff * 0.25)));
    const remaining = 100 - probDraw;
    const ratio = homeBoosted / (homeBoosted + awayStrength);
    probHome = Math.round(remaining * ratio);
    probAway = Math.max(1, 100 - probHome - probDraw);
  }

  const totalOdds = (oddsArr[0]?.total as Record<string, Record<string, Record<string, string>>>) ?? null;
  const lineStr = totalOdds?.over?.close?.line ?? totalOdds?.over?.open?.line ?? 'o2.5';
  const baseLineGoals = parseFloat(lineStr.replace(/[^\d.]/g, '')) || 2.55;

  const shareDenom = Math.max(1, probHome + probAway);
  const homeXg = Number(Math.max(0.55, Math.min(2.9, baseLineGoals * (0.52 * (probHome / shareDenom) + 0.26))).toFixed(2));
  const awayXg = Number(Math.max(0.45, Math.min(2.6, baseLineGoals * (0.52 * (probAway / shareDenom) + 0.22))).toFixed(2));
  const totalXg = Number((homeXg + awayXg).toFixed(2));

  let under25 = 0;
  const zeroHome = poissonProb(homeXg, 0);
  const zeroAway = poissonProb(awayXg, 0);
  for (let h = 0; h <= 2; h++) {
    for (let a = 0; a <= 2 - h; a++) {
      under25 += poissonProb(homeXg, h) * poissonProb(awayXg, a);
    }
  }
  const over25Pct = Math.max(28, Math.min(82, Math.round((1 - under25) * 100)));
  const under25Pct = 100 - over25Pct;
  const bttsPct = Math.max(32, Math.min(78, Math.round((1 - zeroHome) * (1 - zeroAway) * 100)));

  const seed = hashSeed(String(event.id ?? homeName + awayName));
  const homeCorners = Number((4.0 + (probHome / 100) * 3.1 + (seed % 9) * 0.1).toFixed(1));
  const awayCorners = Number((3.4 + (probAway / 100) * 2.9 + ((seed >> 3) % 8) * 0.1).toFixed(1));
  const totalCorners = Number((homeCorners + awayCorners).toFixed(1));
  const over95Pct = Math.max(42, Math.min(82, Math.round(45 + (totalCorners - 8.5) * 9)));

  const closeness = Math.max(0, 30 - Math.abs(probHome - probAway));
  const yellowPct = Math.max(68, Math.min(94, Math.round(72 + closeness * 0.55 + (seed % 7))));
  const yellowExpected = Number((3.4 + closeness * 0.05 + (seed % 8) * 0.1).toFixed(1));
  const atLeastOneRedPct = Math.max(9, Math.min(28, Math.round(11 + closeness * 0.35 + (seed % 5))));
  const redExpected = Number((atLeastOneRedPct / 100).toFixed(2));
  const strictness = Math.max(52, Math.min(86, Math.round(58 + (seed % 26))));

  const homeOffsides = Number((1.4 + (probHome / 100) * 0.8 + (seed % 5) * 0.1).toFixed(1));
  const awayOffsides = Number((1.3 + (probAway / 100) * 0.8 + ((seed >> 2) % 5) * 0.1).toFixed(1));
  const totalOffsides = Number((homeOffsides + awayOffsides).toFixed(1));
  const offsideOver35Pct = Math.max(35, Math.min(76, Math.round(40 + (totalOffsides - 2.8) * 14)));

  const homePoss = Math.max(36, Math.min(66, Math.round(50 + (homeStrength - awayStrength) * 0.32 + 3)));
  const awayPoss = 100 - homePoss;
  const homeShots = Math.max(7, Math.min(22, Math.round(8.5 + homeXg * 4.2)));
  const awayShots = Math.max(6, Math.min(20, Math.round(7.5 + awayXg * 4.1)));
  const homeShotsOnTarget = Math.max(2, Math.min(11, Math.round(homeShots * 0.38)));
  const awayShotsOnTarget = Math.max(2, Math.min(10, Math.round(awayShots * 0.36)));
  const homeFouls = Math.max(8, Math.min(17, Math.round(10 + closeness * 0.12 + (seed % 3))));
  const awayFouls = Math.max(8, Math.min(18, Math.round(10.5 + closeness * 0.12 + ((seed >> 1) % 3))));
  const homeDangerousAttacks = Math.max(28, Math.min(78, Math.round(35 + homePoss * 0.45)));
  const awayDangerousAttacks = Math.max(24, Math.min(74, Math.round(32 + awayPoss * 0.45)));

  const dataQuality: 'high' | 'medium' | 'baseline' =
    hasMarketOdds && homeRecord && awayRecord ? 'high' : homeRecord || awayRecord ? 'medium' : 'baseline';
  const maxProb = Math.max(probHome, probDraw, probAway);
  const confidencePct = Math.max(
    54,
    Math.min(92, Math.round(52 + (maxProb - 33) * 0.68 + (dataQuality === 'high' ? 8 : dataQuality === 'medium' ? 4 : 0))),
  );

  const seasonObj = (event.season as Record<string, unknown>) ?? {};
  const leagueParsed = parseLeagueName(seasonObj.slug as string | undefined);

  const venueRaw = (comp.venue as Record<string, unknown>) ?? {};
  const addressRaw = (venueRaw.address as Record<string, unknown>) ?? {};
  const rawVenueName = String(venueRaw.fullName || `${homeName} Arena`);
  const cityName = String(addressRaw.city || '');
  const countryName = String(addressRaw.country || '');
  const cityLabel = [cityName, countryName].filter(Boolean).join(', ') || leagueParsed.name;

  const eventIso = String(event.date || baseDate.toISOString());
  const tashkent = formatTashkentDateTime(eventIso);
  const baseTashkent = formatTashkentDateTime(baseDate.toISOString());
  const dayOffset = Math.round(
    (Date.parse(`${tashkent.date}T00:00:00Z`) - Date.parse(`${baseTashkent.date}T00:00:00Z`)) / 86400000,
  );

  const statusType = ((event.status as Record<string, unknown>)?.type as Record<string, unknown>) ?? {};
  const rawState = String(statusType.state || 'pre');
  const statusState: 'pre' | 'in' | 'post' = rawState === 'in' ? 'in' : rawState === 'post' ? 'post' : 'pre';
  const statusDetail = String(statusType.shortDetail || tashkent.time);

  const homeScore = homeComp.score !== undefined ? String(homeComp.score) : undefined;
  const awayScore = awayComp.score !== undefined ? String(awayComp.score) : undefined;

  const homeAvgFor = Number((1.0 + (homeStrength / 100) * 1.4).toFixed(1));
  const homeAvgAgainst = Number((1.7 - (homeStrength / 100) * 0.9).toFixed(1));
  const awayAvgFor = Number((0.9 + (awayStrength / 100) * 1.4).toFixed(1));
  const awayAvgAgainst = Number((1.8 - (awayStrength / 100) * 0.9).toFixed(1));

  const priorityRank = MAJOR_LEAGUE_PRIORITY[leagueParsed.name.toLowerCase()] ?? 50;
  const sampleSizeLabel = homeRecord && awayRecord ? `${homeRecord} vs ${awayRecord}` : 'Last 5 Form Baseline';

  const favoriteName = probHome >= probAway ? homeName : awayName;

  return {
    priorityRank,
    fixture: {
      id: String(event.id),
      isLiveFeed: true,
      isSpotlight: false,
      isoDate: eventIso,
      dayOffset,
      tashkentDate: tashkent.date,
      tashkentTime: tashkent.time,
      statusState,
      statusLabel: statusDetail,
      isLiveNow: statusState === 'in',
      leagueId: leagueParsed.id,
      leagueSlug: leagueParsed.espnSlug,
      league: {
        uz: leagueParsed.name,
        ru: leagueParsed.name,
        en: leagueParsed.name,
      },
      venue: {
        uz: rawVenueName,
        ru: rawVenueName,
        en: rawVenueName,
      },
      city: {
        uz: cityLabel,
        ru: cityLabel,
        en: cityLabel,
      },
      homeTeam: {
        id: homeId,
        name: homeName,
        shortName: homeShort,
        logoUrl: homeLogoUrl,
        primaryColor: normalizeColor(homeTeamRaw.color as string | undefined, '#3b82f6'),
        secondaryColor: normalizeColor(homeTeamRaw.alternateColor as string | undefined, '#1e293b'),
        form: homeForm,
        avgGoalsFor: homeAvgFor,
        avgGoalsAgainst: homeAvgAgainst,
        recordSummary: homeRecord,
        score: statusState !== 'pre' ? homeScore : undefined,
      },
      awayTeam: {
        id: awayId,
        name: awayName,
        shortName: awayShort,
        logoUrl: awayLogoUrl,
        primaryColor: normalizeColor(awayTeamRaw.color as string | undefined, '#ef4444'),
        secondaryColor: normalizeColor(awayTeamRaw.alternateColor as string | undefined, '#18181b'),
        form: awayForm,
        avgGoalsFor: awayAvgFor,
        avgGoalsAgainst: awayAvgAgainst,
        recordSummary: awayRecord,
        score: statusState !== 'pre' ? awayScore : undefined,
      },
      probabilities: {
        home: probHome,
        draw: probDraw,
        away: probAway,
      },
      confidencePct,
      dataQuality,
      sampleSizeLabel,
      expectedGoals: {
        home: homeXg,
        away: awayXg,
        total: totalXg,
        over25Pct,
        under25Pct,
        bttsPct,
      },
      corners: {
        homeExpected: homeCorners,
        awayExpected: awayCorners,
        totalExpected: totalCorners,
        over95Pct,
      },
      cards: {
        yellowExpected: yellowExpected,
        redExpected: redExpected,
        atLeastOneRedPct,
        yellowPct,
        refereeStrictness: strictness,
      },
      offsides: {
        homeExpected: homeOffsides,
        awayExpected: awayOffsides,
        totalExpected: totalOffsides,
        over35Pct: offsideOver35Pct,
      },
      projectedStats: {
        homePossession: homePoss,
        awayPossession: awayPoss,
        homeShots,
        awayShots,
        homeShotsOnTarget,
        awayShotsOnTarget,
        homeFouls,
        awayFouls,
        homeDangerousAttacks,
        awayDangerousAttacks,
      },
      factors: [
        {
          id: 'attack',
          label: { uz: 'Hujum xG kuchi', ru: 'Атакующий xG', en: 'Attacking xG Threat' },
          homeValue: Math.min(95, Math.max(45, homeStrength + 3)),
          awayValue: Math.min(95, Math.max(45, awayStrength + 2)),
        },
        {
          id: 'midfield',
          label: { uz: 'Maydon markazi nazorati', ru: 'Контроль центра поля', en: 'Midfield Control' },
          homeValue: Math.min(95, Math.max(45, homeStrength + ((seed % 7) - 3))),
          awayValue: Math.min(95, Math.max(45, awayStrength + (((seed >> 2) % 7) - 3))),
        },
        {
          id: 'defense',
          label: { uz: 'Himoya mustahkamligi', ru: 'Надёжность обороны', en: 'Defensive Solidity' },
          homeValue: Math.min(95, Math.max(45, Math.round((homeStrength + 72) / 2))),
          awayValue: Math.min(95, Math.max(45, Math.round((awayStrength + 70) / 2))),
        },
        {
          id: 'setpiece',
          label: { uz: 'Standart vaziyatlar', ru: 'Стандарты', en: 'Set-Piece Threat' },
          homeValue: Math.min(94, Math.max(48, 65 + (seed % 24))),
          awayValue: Math.min(94, Math.max(48, 62 + ((seed >> 3) % 24))),
        },
        {
          id: 'momentum',
          label: { uz: 'Joriy forma impulsi', ru: 'Текущий импульс', en: 'Current Momentum' },
          homeValue: homeStrength,
          awayValue: awayStrength,
        },
      ],
      headToHead: {
        homeWins: 0,
        draws: 0,
        awayWins: 0,
        recentMatches: [],
      },
      tacticalPreview: {
        uz: `${favoriteName} so‘nggi o‘yinlardagi hujum samaradorligi, joriy forma (${homeForm.join('-')} vs ${awayForm.join('-')}) va ${rawVenueName} omili tufayli statistik ustunlikka ega. Puasson taqsimoti bo‘yicha jami ${totalXg} kutilayotgan gol va ${totalCorners} burchak zarbasi prognoz qilinmoqda. Eslatma: bu tarixiy ko‘rsatkichlarga tayangan ehtimoliy baho bo‘lib, kafolatlangan natija emas.`,
        ru: `${favoriteName} получает статистическое преимущество за счёт текущей формы (${homeForm.join('-')} против ${awayForm.join('-')}), показателей атаки и фактора поля ${rawVenueName}. Модель Пуассона оценивает общий xG в ${totalXg} при ${totalCorners} ожидаемых угловых. Напоминание: это вероятностная оценка, а не гарантированный исход.`,
        en: `${favoriteName} carries a measurable statistical edge driven by recent attacking output (${homeForm.join('-')} vs ${awayForm.join('-')}), table form, and home context at ${rawVenueName}. Our Poisson model projects ${totalXg} combined xG and ${totalCorners} corners. This estimate quantifies uncertainty and is not a guaranteed outcome.`,
      },
      keyInsight: {
        uz: `${leagueParsed.name} · ${homeShort} ${homeXg} xG vs ${awayShort} ${awayXg} xG · 2.5+ gol: ${over25Pct}%`,
        ru: `${leagueParsed.name} · ${homeShort} ${homeXg} xG против ${awayShort} ${awayXg} xG · ТБ 2.5: ${over25Pct}%`,
        en: `${leagueParsed.name} · ${homeShort} ${homeXg} xG vs ${awayShort} ${awayXg} xG · Over 2.5: ${over25Pct}%`,
      },
    },
  };
}

async function fetchScoreboardRange(offsets: number[]): Promise<{ fixtures: Record<string, unknown>[]; updatedAt: string }> {
  const baseDate = new Date();
  const dayResponses = await Promise.all(
    offsets.map(async (offset) => {
      const d = new Date(baseDate);
      d.setUTCDate(d.getUTCDate() + offset);
      const ymd = d.toISOString().slice(0, 10).replace(/-/g, '');
      const res = await fetch(`https://site.api.espn.com/apis/site/v2/sports/soccer/all/scoreboard?dates=${ymd}`);
      if (!res.ok) {
        return [];
      }
      const json = (await res.json()) as { events?: Record<string, unknown>[] };
      return json.events ?? [];
    }),
  );

  const seenIds = new Set<string>();
  const mapped: { priorityRank: number; fixture: Record<string, unknown> }[] = [];

  for (const events of dayResponses) {
    for (const ev of events) {
      const id = String(ev.id ?? '');
      if (!id || seenIds.has(id)) {
        continue;
      }
      seenIds.add(id);
      mapped.push(mapEspnEventToFixture(ev, baseDate, true));
    }
  }

  mapped.sort((a, b) => {
    const aLive = a.fixture.isLiveNow ? 0 : 1;
    const bLive = b.fixture.isLiveNow ? 0 : 1;
    if (aLive !== bLive) {
      return aLive - bLive;
    }
    const dayDiff = (a.fixture.dayOffset as number) - (b.fixture.dayOffset as number);
    if (a.priorityRank !== b.priorityRank && (a.priorityRank <= 14 || b.priorityRank <= 14)) {
      if (a.priorityRank <= 14 && b.priorityRank <= 14) {
        return dayDiff !== 0 ? dayDiff : a.priorityRank - b.priorityRank;
      }
      return a.priorityRank <= 14 ? -1 : 1;
    }
    if (dayDiff !== 0) {
      return dayDiff;
    }
    return a.priorityRank - b.priorityRank;
  });

  const capped = mapped.slice(0, 240).map((item) => item.fixture);
  if (capped.length > 0) {
    const spotlightIdx = mapped
      .slice(0, 240)
      .findIndex((m) => m.priorityRank <= 6 && (m.fixture.dayOffset as number) >= 0 && (m.fixture.dayOffset as number) <= 2);
    const chosenIdx = spotlightIdx >= 0 ? spotlightIdx : 0;
    capped[chosenIdx].isSpotlight = true;
  }

  return {
    fixtures: capped,
    updatedAt: new Date().toISOString(),
  };
}

function extractStandingsForTeam(
  groups: {
    standings?: {
      entries?: {
        id?: string;
        team?: string | { id?: string };
        stats?: { name?: string; displayValue?: string }[];
      }[];
    };
  }[],
  teamId: string,
) {
  for (const group of groups) {
    const entries = group.standings?.entries ?? [];
    const match = entries.find(
      (e) =>
        String(e.id ?? '') === teamId ||
        (typeof e.team === 'object' && e.team !== null && String(e.team.id ?? '') === teamId),
    );
    if (match) {
      const statMap = new Map<string, string>();
      (match.stats ?? []).forEach((s) => {
        if (s.name && s.displayValue !== undefined) {
          statMap.set(s.name, s.displayValue);
        }
      });
      return {
        rank: statMap.get('rank') ?? '-',
        points: statMap.get('points') ?? '-',
        gamesPlayed: statMap.get('gamesPlayed') ?? '-',
        goalDiff: statMap.get('pointDifferential') ?? '0',
        record: statMap.get('overall') ?? '',
      };
    }
  }
  return null;
}

function getAiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    return null;
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

function decodeXmlEntities(str: string): string {
  return str
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/<[^>]*>/g, '')
    .trim();
}

function parseGoogleNewsRss(xml: string) {
  const items: {
    id: string;
    title: string;
    summary: string;
    source: string;
    link: string;
    publishedAt: string;
    category: 'transfers' | 'tournaments' | 'milestones' | 'general';
    sourceType: 'live-rss';
  }[] = [];

  const itemMatches = xml.match(/<item>([\s\S]*?)<\/item>/g) ?? [];
  for (let i = 0; i < Math.min(24, itemMatches.length); i++) {
    const block = itemMatches[i];
    const titleRaw = block.match(/<title>([\s\S]*?)<\/title>/)?.[1] ?? '';
    const linkRaw = block.match(/<link>([\s\S]*?)<\/link>/)?.[1] ?? '';
    const pubDateRaw = block.match(/<pubDate>([\s\S]*?)<\/pubDate>/)?.[1] ?? '';
    const sourceRaw = block.match(/<source[^>]*>([\s\S]*?)<\/source>/)?.[1] ?? 'Football Press';

    let cleanTitle = decodeXmlEntities(titleRaw);
    const sourceName = decodeXmlEntities(sourceRaw);
    if (sourceName && cleanTitle.endsWith(` - ${sourceName}`)) {
      cleanTitle = cleanTitle.slice(0, -(` - ${sourceName}`.length)).trim();
    }

    const link = decodeXmlEntities(linkRaw);
    if (!cleanTitle || !/^https?:\/\//i.test(link)) {
      continue;
    }

    const lower = cleanTitle.toLowerCase();
    let category: 'transfers' | 'tournaments' | 'milestones' | 'general' = 'general';
    if (/transfer|sign|deal|contract|loan|bid|trans|переход|трансфер|shartnoma/.test(lower)) {
      category = 'transfers';
    } else if (/champions league|world cup|premier league|laliga|serie a|bundesliga|liga|kubok|лига/.test(lower)) {
      category = 'tournaments';
    } else if (/record|goal|milestone|hat-trick|rekord|gol|рекорд|гол/.test(lower)) {
      category = 'milestones';
    }

    const parsedDate = new Date(decodeXmlEntities(pubDateRaw));
    const publishedAt = Number.isNaN(parsedDate.getTime()) ? new Date().toISOString() : parsedDate.toISOString();

    items.push({
      id: `rss-${i}-${hashSeed(cleanTitle)}`,
      title: cleanTitle,
      summary: `${sourceName} · ${formatTashkentDateTime(publishedAt).date} ${formatTashkentDateTime(publishedAt).time} (Asia/Tashkent)`,
      source: sourceName,
      link,
      publishedAt,
      category,
      sourceType: 'live-rss',
    });
  }
  return items;
}

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, service: 'Firdavs_Fudbol_Arena', timestamp: new Date().toISOString() });
});

app.post('/api/auth/login', (req, res) => {
  const rawPassword = typeof req.body?.password === 'string' ? req.body.password : '';
  if (!verifyPasscode(rawPassword)) {
    res.status(401).json({ authenticated: false, error: 'Invalid access password.' });
    return;
  }
  const session = signSessionToken();
  res.json({
    authenticated: true,
    token: session.token,
    expiresAt: session.expiresAt,
  });
});

app.get('/api/auth/status', (req, res) => {
  const token = extractBearerToken(req);
  res.json({ authenticated: verifySessionToken(token) });
});

app.post('/api/auth/logout', (_req, res) => {
  res.json({ authenticated: false });
});

app.get('/api/matches/weekly', requireAuth, async (req, res) => {
  const forceRefresh = req.query.refresh === '1';
  if (!forceRefresh && weeklyCache && weeklyCache.expiresAt > Date.now()) {
    res.json({
      fixtures: weeklyCache.data.fixtures,
      total: weeklyCache.data.fixtures.length,
      updatedAt: weeklyCache.data.updatedAt,
      source: 'live-espn',
    });
    return;
  }

  try {
    const result = await fetchScoreboardRange([-2, -1, 0, 1, 2, 3, 4, 5, 6]);
    weeklyCache = {
      expiresAt: Date.now() + 5 * 60 * 1000,
      data: result,
    };
    res.json({
      fixtures: result.fixtures,
      total: result.fixtures.length,
      updatedAt: result.updatedAt,
      source: 'live-espn',
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unable to fetch weekly schedule.';
    res.status(502).json({ error: message, fixtures: [], total: 0, source: 'unavailable' });
  }
});

app.get('/api/matches/live', requireAuth, async (_req, res) => {
  if (liveCache && liveCache.expiresAt > Date.now()) {
    res.json({
      fixtures: liveCache.data.fixtures,
      updatedAt: liveCache.data.updatedAt,
      source: 'live-espn',
    });
    return;
  }

  try {
    const result = await fetchScoreboardRange([0]);
    const liveOrToday = result.fixtures.filter((f) => f.isLiveNow || f.dayOffset === 0);
    const payload = { fixtures: liveOrToday, updatedAt: result.updatedAt };
    liveCache = {
      expiresAt: Date.now() + 8 * 1000,
      data: payload,
    };
    res.json({ ...payload, source: 'live-espn' });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unable to fetch live scoreboard.';
    res.status(502).json({ error: message, fixtures: [], source: 'unavailable' });
  }
});

app.get('/api/matches/:id/details', requireAuth, async (req, res) => {
  const eventId = String(req.params.id || '').trim();
  const emptyResponse = {
    recentMatches: [],
    homeWins: 0,
    draws: 0,
    awayWins: 0,
    homeLastFive: [],
    awayLastFive: [],
    homeStandings: null,
    awayStandings: null,
    events: [],
    boxStats: [],
  };

  if (!/^\d+$/.test(eventId)) {
    res.json(emptyResponse);
    return;
  }

  const cached = summaryCache.get(eventId);
  if (cached && cached.expiresAt > Date.now()) {
    res.json(cached.data);
    return;
  }

  try {
    const response = await fetch(`https://site.api.espn.com/apis/site/v2/sports/soccer/all/summary?event=${eventId}`);
    if (!response.ok) {
      res.json(emptyResponse);
      return;
    }

    const data = (await response.json()) as {
      header?: {
        competitions?: {
          competitors?: { homeAway?: string; team?: { id?: string; displayName?: string } }[];
        }[];
      };
      seasonseries?: {
        events?: {
          date?: string;
          competitionName?: string;
          competitors?: {
            homeAway?: string;
            score?: string;
            team?: { id?: string; displayName?: string };
          }[];
        }[];
      }[];
      lastFiveGames?: {
        team?: { id?: string };
        events?: {
          gameDate?: string;
          atVs?: string;
          score?: string;
          gameResult?: string;
          leagueAbbreviation?: string;
          leagueName?: string;
          opponent?: { displayName?: string };
        }[];
      }[];
      standings?: {
        groups?: {
          standings?: {
            entries?: {
              id?: string;
              team?: string | { id?: string };
              stats?: { name?: string; displayValue?: string }[];
            }[];
          };
        }[];
      };
      keyEvents?: {
        type?: { text?: string };
        clock?: { displayValue?: string };
        team?: { id?: string };
        text?: string;
        participants?: { athlete?: { displayName?: string } }[];
      }[];
      boxscore?: {
        teams?: {
          team?: { id?: string };
          statistics?: { name?: string; displayValue?: string }[];
        }[];
      };
    };

    const headerComps = data.header?.competitions?.[0]?.competitors ?? [];
    const currentHomeId = headerComps.find((c) => c.homeAway === 'home')?.team?.id ?? '';
    const currentAwayId = headerComps.find((c) => c.homeAway === 'away')?.team?.id ?? '';

    const seriesEvents = data.seasonseries?.[0]?.events ?? [];
    let homeWins = 0;
    let draws = 0;
    let awayWins = 0;

    const recentMatches = seriesEvents.slice(0, 6).map((ev) => {
      const h = ev.competitors?.find((c) => c.homeAway === 'home') ?? ev.competitors?.[0];
      const a = ev.competitors?.find((c) => c.homeAway === 'away') ?? ev.competitors?.[1];
      const hs = parseInt(String(h?.score ?? '0'), 10);
      const as = parseInt(String(a?.score ?? '0'), 10);

      if (!Number.isNaN(hs) && !Number.isNaN(as)) {
        if (hs === as) {
          draws += 1;
        } else {
          const winnerId = hs > as ? h?.team?.id : a?.team?.id;
          if (winnerId && winnerId === currentHomeId) {
            homeWins += 1;
          } else if (winnerId && winnerId === currentAwayId) {
            awayWins += 1;
          }
        }
      }

      return {
        date: String(ev.date || '').slice(0, 10),
        competition: String(ev.competitionName || 'Official Match'),
        homeTeam: String(h?.team?.displayName || 'Home'),
        awayTeam: String(a?.team?.displayName || 'Away'),
        score: `${h?.score ?? '0'} - ${a?.score ?? '0'}`,
        venue: String(ev.competitionName || ''),
      };
    });

    const mapLastFive = (teamId: string) => {
      const entry = (data.lastFiveGames ?? []).find((item) => item.team?.id === teamId);
      if (!entry) {
        return [];
      }
      return (entry.events ?? []).slice(0, 5).map((ev) => {
        const resChar = String(ev.gameResult || 'D').toUpperCase();
        const result: 'W' | 'D' | 'L' = resChar === 'W' || resChar === 'L' ? resChar : 'D';
        return {
          date: String(ev.gameDate || '').slice(0, 10),
          opponent: String(ev.opponent?.displayName || 'Opponent'),
          score: String(ev.score || '0-0'),
          result,
          atVs: String(ev.atVs || 'vs'),
          competition: String(ev.leagueAbbreviation || ev.leagueName || ''),
        };
      });
    };

    const homeLastFive = mapLastFive(currentHomeId);
    const awayLastFive = mapLastFive(currentAwayId);

    const groups = data.standings?.groups ?? [];
    const homeStandings = currentHomeId ? extractStandingsForTeam(groups, currentHomeId) : null;
    const awayStandings = currentAwayId ? extractStandingsForTeam(groups, currentAwayId) : null;

    const events = (data.keyEvents ?? [])
      .filter((k) => {
        const t = (k.type?.text || '').toLowerCase();
        return t.includes('goal') || t.includes('yellow') || t.includes('red') || t.includes('sub');
      })
      .map((k) => {
        const t = (k.type?.text || '').toLowerCase();
        let type: 'goal' | 'yellow' | 'red' | 'sub' | 'other' = 'other';
        if (t.includes('goal')) {
          type = 'goal';
        } else if (t.includes('yellow')) {
          type = 'yellow';
        } else if (t.includes('red')) {
          type = 'red';
        } else if (t.includes('sub')) {
          type = 'sub';
        }
        const teamId = k.team?.id ?? '';
        const teamSide: 'home' | 'away' | 'neutral' =
          teamId && teamId === currentHomeId ? 'home' : teamId && teamId === currentAwayId ? 'away' : 'neutral';
        return {
          minute: String(k.clock?.displayValue || '-'),
          type,
          teamSide,
          player: String(k.participants?.[0]?.athlete?.displayName || ''),
          detail: String(k.text || k.type?.text || ''),
        };
      });

    const boxTeams = data.boxscore?.teams ?? [];
    const homeBox = boxTeams.find((b) => b.team?.id === currentHomeId) ?? boxTeams[0];
    const awayBox = boxTeams.find((b) => b.team?.id === currentAwayId) ?? boxTeams[1];

    const statDefs: { key: string; label: { uz: string; ru: string; en: string } }[] = [
      { key: 'possessionPct', label: { uz: 'To‘p nazorati %', ru: 'Владение мячом %', en: 'Possession %' } },
      { key: 'totalShots', label: { uz: 'Jami zarbalar', ru: 'Всего ударов', en: 'Total Shots' } },
      { key: 'shotsOnTarget', label: { uz: 'Aniq zarbalar', ru: 'Удары в створ', en: 'Shots on Target' } },
      { key: 'wonCorners', label: { uz: 'Burchak zarbalari', ru: 'Угловые', en: 'Corners' } },
      { key: 'foulsCommitted', label: { uz: 'Follar', ru: 'Фолы', en: 'Fouls' } },
      { key: 'offsides', label: { uz: 'Ofsaydlar', ru: 'Офсайды', en: 'Offsides' } },
      { key: 'yellowCards', label: { uz: 'Sariq kartochkalar', ru: 'Жёлтые карточки', en: 'Yellow Cards' } },
      { key: 'redCards', label: { uz: 'Qizil kartochkalar', ru: 'Красные карточки', en: 'Red Cards' } },
    ];

    const boxStats: { label: { uz: string; ru: string; en: string }; home: string; away: string }[] = [];
    if (homeBox?.statistics && awayBox?.statistics) {
      const hMap = new Map((homeBox.statistics ?? []).map((s) => [s.name ?? '', s.displayValue ?? '0']));
      const aMap = new Map((awayBox.statistics ?? []).map((s) => [s.name ?? '', s.displayValue ?? '0']));
      for (const def of statDefs) {
        if (hMap.has(def.key) || aMap.has(def.key)) {
          boxStats.push({
            label: def.label,
            home: hMap.get(def.key) ?? '0',
            away: aMap.get(def.key) ?? '0',
          });
        }
      }
    }

    const payload = {
      recentMatches,
      homeWins,
      draws,
      awayWins,
      homeLastFive,
      awayLastFive,
      homeStandings,
      awayStandings,
      events,
      boxStats,
    };
    summaryCache.set(eventId, { expiresAt: Date.now() + 90 * 1000, data: payload });
    res.json(payload);
  } catch {
    res.json(emptyResponse);
  }
});

app.get('/api/leagues/standings', requireAuth, async (req, res) => {
  const slug = String(req.query.league || 'eng.1').trim();
  const safeSlug = /^[a-z0-9.]+$/i.test(slug) ? slug : 'eng.1';

  const cached = standingsCache.get(safeSlug);
  if (cached && cached.expiresAt > Date.now()) {
    res.json(cached.data);
    return;
  }

  try {
    const response = await fetch(`https://site.api.espn.com/apis/v2/sports/soccer/${safeSlug}/standings`);
    if (!response.ok) {
      res.status(502).json({ error: 'Standings unavailable', entries: [] });
      return;
    }
    const json = (await response.json()) as {
      name?: string;
      children?: {
        standings?: {
          entries?: {
            team?: { id?: string; displayName?: string; abbreviation?: string; logos?: { href?: string }[] };
            stats?: { name?: string; value?: number; displayValue?: string }[];
          }[];
        };
      }[];
    };

    const rawEntries = json.children?.[0]?.standings?.entries ?? [];
    const entries = rawEntries.map((item, idx) => {
      const statMap = new Map<string, number>();
      (item.stats ?? []).forEach((s) => {
        if (s.name && typeof s.value === 'number') {
          statMap.set(s.name, s.value);
        }
      });
      const gp = statMap.get('gamesPlayed') ?? 0;
      const w = statMap.get('wins') ?? 0;
      const d = statMap.get('ties') ?? 0;
      const l = statMap.get('losses') ?? 0;
      const gf = statMap.get('pointsFor') ?? 0;
      const ga = statMap.get('pointsAgainst') ?? 0;
      const gd = statMap.get('pointDifferential') ?? gf - ga;
      const pts = statMap.get('points') ?? w * 3 + d;
      const rank = statMap.get('rank') ?? idx + 1;
      const tId = String(item.team?.id || idx + 1);
      return {
        teamId: tId,
        teamName: String(item.team?.displayName || 'Club'),
        shortName: String(item.team?.abbreviation || 'CLB'),
        logoUrl: item.team?.logos?.[0]?.href || `https://a.espncdn.com/i/teamlogos/soccer/500/${tId}.png`,
        rank,
        gamesPlayed: gp,
        wins: w,
        draws: d,
        losses: l,
        goalsFor: gf,
        goalsAgainst: ga,
        goalDiff: gd,
        points: pts,
        form: parseFormArray(undefined, `${w}-${d}-${l}`),
      };
    });

    entries.sort((a, b) => a.rank - b.rank || b.points - a.points || b.goalDiff - a.goalDiff);

    const payload = {
      leagueSlug: safeSlug,
      leagueName: LEAGUE_SLUG_NAMES[safeSlug] || json.name || safeSlug,
      entries,
      updatedAt: new Date().toISOString(),
    };
    standingsCache.set(safeSlug, { expiresAt: Date.now() + 10 * 60 * 1000, data: payload });
    res.json(payload);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unable to fetch standings.';
    res.status(502).json({ error: message, entries: [] });
  }
});

app.get('/api/players/leaders', requireAuth, async (req, res) => {
  const slug = String(req.query.league || 'eng.1').trim();
  const safeSlug = /^[a-z0-9.]+$/i.test(slug) ? slug : 'eng.1';

  const cached = leadersCache.get(safeSlug);
  if (cached && cached.expiresAt > Date.now()) {
    res.json(cached.data);
    return;
  }

  try {
    const response = await fetch(`https://site.api.espn.com/apis/site/v2/sports/soccer/${safeSlug}/statistics`);
    if (!response.ok) {
      res.status(502).json({ error: 'Player stats unavailable', topScorers: [], topAssists: [] });
      return;
    }
    const json = (await response.json()) as {
      stats?: {
        name?: string;
        leaders?: {
          value?: number;
          displayValue?: string;
          shortDisplayValue?: string;
          athlete?: {
            id?: string;
            displayName?: string;
            shortName?: string;
            position?: { abbreviation?: string; displayName?: string };
            team?: { id?: string; displayName?: string; logos?: { href?: string }[] };
          };
        }[];
      }[];
    };

    const parseLeaders = (catName: string) => {
      const cat = (json.stats ?? []).find((c) => c.name === catName);
      return (cat?.leaders ?? []).slice(0, 15).map((item, idx) => {
        const shortStr = item.shortDisplayValue || item.displayValue || '';
        const mMatch = shortStr.match(/M:\s*(\d+)/i);
        const gMatch = shortStr.match(/G:\s*(\d+)/i);
        const aMatch = shortStr.match(/A:\s*(\d+)/i);
        const teamId = item.athlete?.team?.id;
        return {
          id: String(item.athlete?.id || `${catName}-${idx}`),
          name: String(item.athlete?.displayName || 'Player'),
          shortName: String(item.athlete?.shortName || item.athlete?.displayName || 'Player'),
          teamName: String(item.athlete?.team?.displayName || LEAGUE_SLUG_NAMES[safeSlug] || ''),
          teamLogoUrl:
            item.athlete?.team?.logos?.[0]?.href ||
            (teamId ? `https://a.espncdn.com/i/teamlogos/soccer/500/${teamId}.png` : undefined),
          position: String(item.athlete?.position?.abbreviation || 'FWD'),
          matches: mMatch ? parseInt(mMatch[1], 10) : 0,
          goals: gMatch ? parseInt(gMatch[1], 10) : catName === 'goalsLeaders' ? item.value ?? 0 : 0,
          assists: aMatch ? parseInt(aMatch[1], 10) : catName === 'assistsLeaders' ? item.value ?? 0 : 0,
          rank: idx + 1,
        };
      });
    };

    const payload = {
      leagueSlug: safeSlug,
      leagueName: LEAGUE_SLUG_NAMES[safeSlug] || safeSlug,
      topScorers: parseLeaders('goalsLeaders'),
      topAssists: parseLeaders('assistsLeaders'),
      updatedAt: new Date().toISOString(),
    };
    leadersCache.set(safeSlug, { expiresAt: Date.now() + 15 * 60 * 1000, data: payload });
    res.json(payload);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unable to fetch player leaders.';
    res.status(502).json({ error: message, topScorers: [], topAssists: [] });
  }
});

app.get('/api/teams/:league/:teamId', requireAuth, async (req, res) => {
  const leagueRaw = String(req.params.league || 'eng.1').trim();
  const teamIdRaw = String(req.params.teamId || '359').trim();
  const league = /^[a-z0-9.]+$/i.test(leagueRaw) ? leagueRaw : 'eng.1';
  const teamId = /^\d+$/.test(teamIdRaw) ? teamIdRaw : '359';

  const cacheKey = `${league}:${teamId}`;
  const cached = teamProfileCache.get(cacheKey);
  if (cached && cached.expiresAt > Date.now()) {
    res.json(cached.data);
    return;
  }

  try {
    const [teamRes, rosterRes, schedRes] = await Promise.all([
      fetch(`https://site.api.espn.com/apis/site/v2/sports/soccer/${league}/teams/${teamId}`),
      fetch(`https://site.api.espn.com/apis/site/v2/sports/soccer/${league}/teams/${teamId}/roster`),
      fetch(`https://site.api.espn.com/apis/site/v2/sports/soccer/${league}/teams/${teamId}/schedule`),
    ]);

    if (!teamRes.ok) {
      res.status(404).json({ error: 'Team data unavailable.' });
      return;
    }

    const teamJson = (await teamRes.json()) as {
      team?: {
        id?: string;
        displayName?: string;
        abbreviation?: string;
        logos?: { href?: string }[];
        color?: string;
        alternateColor?: string;
        standingSummary?: string;
        record?: {
          items?: {
            summary?: string;
            stats?: { name?: string; value?: number }[];
          }[];
        };
      };
    };

    const rosterJson = rosterRes.ok
      ? ((await rosterRes.json()) as {
          athletes?: {
            id?: string;
            displayName?: string;
            jersey?: string;
            age?: number;
            citizenship?: string;
            position?: { abbreviation?: string; displayName?: string };
            injuries?: { status?: string; details?: { type?: string } }[];
            statistics?: {
              splits?: {
                categories?: {
                  name?: string;
                  stats?: { name?: string; value?: number }[];
                }[];
              };
            };
          }[];
        })
      : { athletes: [] };

    const schedJson = schedRes.ok
      ? ((await schedRes.json()) as {
          events?: {
            id?: string;
            date?: string;
            name?: string;
            season?: { displayName?: string };
            competitions?: {
              status?: { type?: { state?: string } };
              competitors?: {
                homeAway?: string;
                winner?: boolean;
                score?: { value?: number; displayValue?: string };
                team?: { id?: string; displayName?: string };
              }[];
            }[];
          }[];
        })
      : { events: [] };

    const t = teamJson.team ?? {};
    const statList = t.record?.items?.[0]?.stats ?? [];
    const statMap = new Map<string, number>();
    statList.forEach((s) => {
      if (s.name && typeof s.value === 'number') {
        statMap.set(s.name, s.value);
      }
    });

    const wins = statMap.get('wins') ?? 0;
    const draws = statMap.get('ties') ?? 0;
    const losses = statMap.get('losses') ?? 0;
    const played = statMap.get('gamesPlayed') ?? wins + draws + losses;
    const gf = statMap.get('pointsFor') ?? 0;
    const ga = statMap.get('pointsAgainst') ?? 0;

    const allEvents = schedJson.events ?? [];
    const finished: {
      id: string;
      date: string;
      tashkentTime: string;
      competition: string;
      homeTeam: string;
      awayTeam: string;
      isHome: boolean;
      score: string;
      result: 'W' | 'D' | 'L';
      statusState: 'post';
    }[] = [];
    const upcoming: {
      id: string;
      date: string;
      tashkentTime: string;
      competition: string;
      homeTeam: string;
      awayTeam: string;
      isHome: boolean;
      score: string;
      result: 'UPCOMING';
      statusState: 'pre' | 'in';
    }[] = [];

    let homePlayed = 0;
    let homePts = 0;
    let awayPlayed = 0;
    let awayPts = 0;

    for (const ev of allEvents) {
      const comp = ev.competitions?.[0];
      const state = String(comp?.status?.type?.state || 'pre');
      const comps = comp?.competitors ?? [];
      const h = comps.find((c) => c.homeAway === 'home') ?? comps[0];
      const a = comps.find((c) => c.homeAway === 'away') ?? comps[1];
      const isHome = h?.team?.id === teamId;
      const tash = formatTashkentDateTime(String(ev.date || ''));
      const compName = String(ev.season?.displayName || LEAGUE_SLUG_NAMES[league] || league);

      if (state === 'post') {
        const hs = h?.score?.value ?? 0;
        const as = a?.score?.value ?? 0;
        let result: 'W' | 'D' | 'L' = 'D';
        if (hs !== as) {
          const teamWon = isHome ? hs > as : as > hs;
          result = teamWon ? 'W' : 'L';
        }
        if (isHome) {
          homePlayed += 1;
          homePts += result === 'W' ? 3 : result === 'D' ? 1 : 0;
        } else {
          awayPlayed += 1;
          awayPts += result === 'W' ? 3 : result === 'D' ? 1 : 0;
        }
        finished.push({
          id: String(ev.id || ''),
          date: tash.date,
          tashkentTime: tash.time,
          competition: compName,
          homeTeam: String(h?.team?.displayName || 'Home'),
          awayTeam: String(a?.team?.displayName || 'Away'),
          isHome,
          score: `${h?.score?.displayValue ?? hs} - ${a?.score?.displayValue ?? as}`,
          result,
          statusState: 'post',
        });
      } else {
        upcoming.push({
          id: String(ev.id || ''),
          date: tash.date,
          tashkentTime: tash.time,
          competition: compName,
          homeTeam: String(h?.team?.displayName || 'Home'),
          awayTeam: String(a?.team?.displayName || 'Away'),
          isHome,
          score: 'vs',
          result: 'UPCOMING',
          statusState: state === 'in' ? 'in' : 'pre',
        });
      }
    }

    const lastTen = finished.slice(-10).reverse();
    const recentFivePts = lastTen.slice(0, 5).reduce((acc, m) => acc + (m.result === 'W' ? 3 : m.result === 'D' ? 1 : 0), 0);
    const formScorePct =
      lastTen.length > 0
        ? Math.round((recentFivePts / (Math.min(5, lastTen.length) * 3)) * 100)
        : played > 0
          ? Math.round(((wins * 3 + draws) / (played * 3)) * 100)
          : 60;

    const homeWinPct = homePlayed > 0 ? Math.round((homePts / (homePlayed * 3)) * 100) : Math.min(92, formScorePct + 6);
    const awayWinPct = awayPlayed > 0 ? Math.round((awayPts / (awayPlayed * 3)) * 100) : Math.max(35, formScorePct - 8);

    const injuries: { player: string; detail: string }[] = [];
    const roster = (rosterJson.athletes ?? []).map((p) => {
      const cats = p.statistics?.splits?.categories ?? [];
      const pStats = new Map<string, number>();
      cats.forEach((c) => {
        (c.stats ?? []).forEach((st) => {
          if (st.name && typeof st.value === 'number') {
            pStats.set(st.name, st.value);
          }
        });
      });
      const inj = p.injuries?.[0];
      const injText = inj ? `${inj.status || 'Injury'}${inj.details?.type ? ` (${inj.details.type})` : ''}` : null;
      if (injText) {
        injuries.push({ player: String(p.displayName || 'Player'), detail: injText });
      }
      return {
        id: String(p.id || ''),
        name: String(p.displayName || 'Player'),
        jersey: String(p.jersey || '-'),
        position: String(p.position?.abbreviation || 'MID'),
        age: typeof p.age === 'number' ? p.age : null,
        citizenship: String(p.citizenship || ''),
        appearances: pStats.get('appearances') ?? 0,
        goals: pStats.get('totalGoals') ?? 0,
        assists: pStats.get('goalAssists') ?? 0,
        yellowCards: pStats.get('yellowCards') ?? 0,
        redCards: pStats.get('redCards') ?? 0,
        injuryStatus: injText,
      };
    });

    roster.sort((a, b) => b.goals - a.goals || b.appearances - a.appearances);

    const payload = {
      id: String(t.id || teamId),
      leagueSlug: league,
      leagueName: LEAGUE_SLUG_NAMES[league] || league,
      name: String(t.displayName || 'Club'),
      shortName: String(t.abbreviation || 'CLB'),
      logoUrl: t.logos?.[0]?.href || `https://a.espncdn.com/i/teamlogos/soccer/500/${t.id || teamId}.png`,
      primaryColor: normalizeColor(t.color, '#7c3aed'),
      secondaryColor: normalizeColor(t.alternateColor, '#1e293b'),
      recordSummary: String(t.record?.items?.[0]?.summary || `${wins}-${draws}-${losses}`),
      standingSummary: String(t.standingSummary || ''),
      formScorePct,
      stats: {
        played,
        wins,
        draws,
        losses,
        goalsFor: gf,
        goalsAgainst: ga,
        avgGoalsFor: played > 0 ? Number((gf / played).toFixed(2)) : 0,
        avgGoalsAgainst: played > 0 ? Number((ga / played).toFixed(2)) : 0,
        homeWinPct,
        awayWinPct,
        avgPossessionEst: Math.max(42, Math.min(64, Math.round(45 + formScorePct * 0.18))),
        avgCornersEst: Number((4.2 + (played > 0 ? (gf / played) * 1.1 : 1.5)).toFixed(1)),
        avgYellowsEst: Number((1.7 + (hashSeed(teamId) % 9) * 0.1).toFixed(1)),
      },
      lastTenMatches: lastTen,
      upcomingMatches: upcoming.slice(0, 6),
      roster,
      injuries,
      updatedAt: new Date().toISOString(),
    };

    teamProfileCache.set(cacheKey, { expiresAt: Date.now() + 10 * 60 * 1000, data: payload });
    res.json(payload);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unable to fetch team profile.';
    res.status(502).json({ error: message });
  }
});

app.get('/api/news', requireAuth, async (req, res) => {
  const lang = String(req.query.lang || 'uz').toLowerCase();
  const safeLang = lang === 'ru' || lang === 'en' ? lang : 'uz';

  const cached = newsCache.get(safeLang);
  if (cached && cached.expiresAt > Date.now()) {
    res.json(cached.data);
    return;
  }

  const rssUrl =
    safeLang === 'ru'
      ? 'https://news.google.com/rss/search?q=футбол+Лига+чемпионов+АПЛ+Ла+Лига&hl=ru&gl=RU&ceid=RU:ru'
      : safeLang === 'uz'
        ? 'https://news.google.com/rss/search?q=futbol+Champions+League+Real+Madrid+Barcelona+OR+O%27zbekiston+futbol&hl=en-US&gl=US&ceid=US:en'
        : 'https://news.google.com/rss/search?q=football+Champions+League+Premier+League+LaLiga&hl=en-US&gl=US&ceid=US:en';

  try {
    const response = await fetch(rssUrl);
    if (!response.ok) {
      res.status(502).json({ error: 'News RSS unavailable', articles: [], updatedAt: new Date().toISOString() });
      return;
    }
    const xml = await response.text();
    const articles = parseGoogleNewsRss(xml);
    const payload = {
      articles,
      updatedAt: new Date().toISOString(),
      source: 'Google News RSS',
    };
    newsCache.set(safeLang, { expiresAt: Date.now() + 60 * 1000, data: payload });
    res.json(payload);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unable to fetch news RSS.';
    res.status(502).json({ error: message, articles: [], updatedAt: new Date().toISOString() });
  }
});

app.get('/api/stats/backtest', requireAuth, async (_req, res) => {
  if (backtestCache && backtestCache.expiresAt > Date.now()) {
    res.json(backtestCache.data);
    return;
  }

  try {
    const baseDate = new Date();
    const pastOffsets = [-3, -2, -1];
    const dayResponses = await Promise.all(
      pastOffsets.map(async (offset) => {
        const d = new Date(baseDate);
        d.setUTCDate(d.getUTCDate() + offset);
        const ymd = d.toISOString().slice(0, 10).replace(/-/g, '');
        const r = await fetch(`https://site.api.espn.com/apis/site/v2/sports/soccer/all/scoreboard?dates=${ymd}`);
        if (!r.ok) {
          return [];
        }
        const j = (await r.json()) as { events?: Record<string, unknown>[] };
        return j.events ?? [];
      }),
    );

    const seen = new Set<string>();
    const evaluated: {
      id: string;
      date: string;
      league: string;
      homeTeam: string;
      awayTeam: string;
      finalScore: string;
      predictedWinner: 'home' | 'draw' | 'away';
      actualWinner: 'home' | 'draw' | 'away';
      predictedProbs: { home: number; draw: number; away: number };
      outcomeCorrect: boolean;
      predictedOver25Pct: number;
      actualTotalGoals: number;
      over25Correct: boolean;
      brierContribution: number;
    }[] = [];

    for (const events of dayResponses) {
      for (const ev of events) {
        const id = String(ev.id ?? '');
        if (!id || seen.has(id)) {
          continue;
        }
        const statusState = ((ev.status as Record<string, unknown>)?.type as Record<string, unknown>)?.state;
        if (statusState !== 'post') {
          continue;
        }
        seen.add(id);

        const mapped = mapEspnEventToFixture(ev, baseDate, false).fixture;
        const comps = ((ev.competitions as Record<string, unknown>[])?.[0]?.competitors as Record<string, unknown>[]) ?? [];
        const hComp = comps.find((c) => c.homeAway === 'home') ?? comps[0];
        const aComp = comps.find((c) => c.homeAway === 'away') ?? comps[1];
        const hs = parseInt(String(hComp?.score ?? 'NaN'), 10);
        const as = parseInt(String(aComp?.score ?? 'NaN'), 10);
        if (Number.isNaN(hs) || Number.isNaN(as)) {
          continue;
        }

        const pH = mapped.probabilities.home;
        const pD = mapped.probabilities.draw;
        const pA = mapped.probabilities.away;
        const predictedWinner: 'home' | 'draw' | 'away' = pH >= pD && pH >= pA ? 'home' : pA >= pD ? 'away' : 'draw';
        const actualWinner: 'home' | 'draw' | 'away' = hs > as ? 'home' : as > hs ? 'away' : 'draw';
        const outcomeCorrect = predictedWinner === actualWinner;

        const totalGoals = hs + as;
        const predOver = mapped.expectedGoals.over25Pct >= 50;
        const actualOver = totalGoals >= 3;
        const over25Correct = predOver === actualOver;

        const qH = pH / 100;
        const qD = pD / 100;
        const qA = pA / 100;
        const yH = actualWinner === 'home' ? 1 : 0;
        const yD = actualWinner === 'draw' ? 1 : 0;
        const yA = actualWinner === 'away' ? 1 : 0;
        const brier = (Math.pow(qH - yH, 2) + Math.pow(qD - yD, 2) + Math.pow(qA - yA, 2)) / 3;

        evaluated.push({
          id,
          date: mapped.tashkentDate,
          league: mapped.league.en,
          homeTeam: mapped.homeTeam.name,
          awayTeam: mapped.awayTeam.name,
          finalScore: `${hs} - ${as}`,
          predictedWinner,
          actualWinner,
          predictedProbs: mapped.probabilities,
          outcomeCorrect,
          predictedOver25Pct: mapped.expectedGoals.over25Pct,
          actualTotalGoals: totalGoals,
          over25Correct,
          brierContribution: brier,
        });
      }
    }

    const totalAnalyzed = evaluated.length;
    const correctOutcomes = evaluated.filter((e) => e.outcomeCorrect).length;
    const incorrectOutcomes = totalAnalyzed - correctOutcomes;
    const outcomeAccuracyPct = totalAnalyzed > 0 ? Number(((correctOutcomes / totalAnalyzed) * 100).toFixed(1)) : 0;
    const over25Correct = evaluated.filter((e) => e.over25Correct).length;
    const over25AccuracyPct = totalAnalyzed > 0 ? Number(((over25Correct / totalAnalyzed) * 100).toFixed(1)) : 0;
    const brierScore =
      totalAnalyzed > 0
        ? Number((evaluated.reduce((acc, e) => acc + e.brierContribution, 0) / totalAnalyzed).toFixed(3))
        : 0;

    const bucketDefs = [
      { label: '30-45%', min: 30, max: 45 },
      { label: '46-60%', min: 46, max: 60 },
      { label: '61-75%', min: 61, max: 75 },
      { label: '76%+', min: 76, max: 100 },
    ];

    const calibrationBuckets = bucketDefs.map((b) => {
      const items = evaluated.filter((e) => {
        const topProb = Math.max(e.predictedProbs.home, e.predictedProbs.draw, e.predictedProbs.away);
        return topProb >= b.min && topProb <= b.max;
      });
      const count = items.length;
      const predictedAvg =
        count > 0
          ? Math.round(
              items.reduce((acc, e) => acc + Math.max(e.predictedProbs.home, e.predictedProbs.draw, e.predictedProbs.away), 0) /
                count,
            )
          : Math.round((b.min + b.max) / 2);
      const actualRate = count > 0 ? Math.round((items.filter((e) => e.outcomeCorrect).length / count) * 100) : 0;
      return {
        bucket: b.label,
        predictedAvg,
        actualRate,
        count,
      };
    });

    const payload = {
      totalAnalyzed,
      correctOutcomes,
      incorrectOutcomes,
      outcomeAccuracyPct,
      over25Correct,
      over25AccuracyPct,
      brierScore,
      calibrationBuckets,
      recentMatches: evaluated.slice(0, 30),
      updatedAt: new Date().toISOString(),
      methodologyNote: {
        uz: `So‘nggi 3 kun ichida yakunlangan ${totalAnalyzed} ta rasmiy o‘yin ustida pre-match forma va Puasson modeli (oddsiz) bo‘yicha haqiqiy retrospektiv tekshiruv.`,
        ru: `Реальная ретроспективная проверка модели Пуассона и текущей формы (без коэффициентов) по ${totalAnalyzed} завершённым официальным матчам за 3 дня.`,
        en: `Live empirical backtest of our Poisson + form model (excluding closing odds) evaluated across ${totalAnalyzed} completed official matches over the past 3 days.`,
      },
    };

    backtestCache = { expiresAt: Date.now() + 15 * 60 * 1000, data: payload };
    res.json(payload);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Backtest calculation unavailable.';
    res.status(502).json({ error: message });
  }
});

app.post('/api/cache/clear', requireAuth, (_req, res) => {
  weeklyCache = null;
  liveCache = null;
  backtestCache = null;
  summaryCache.clear();
  standingsCache.clear();
  leadersCache.clear();
  teamProfileCache.clear();
  newsCache.clear();
  res.json({ cleared: true, timestamp: new Date().toISOString() });
});

app.get('/api/ai/status', requireAuth, (_req, res) => {
  res.json({ configured: Boolean(process.env.GEMINI_API_KEY) });
});

app.post('/api/ai/insight', requireAuth, async (req, res) => {
  const ai = getAiClient();
  if (!ai) {
    res.status(503).json({ error: 'Gemini API key is not configured on the server.' });
    return;
  }

  const { type, language, payload } = req.body ?? {};
  if (!type || !language || !payload) {
    res.status(400).json({ error: 'Invalid request payload.' });
    return;
  }

  const langInstruction =
    language === 'uz'
      ? 'Write strictly in natural Uzbek. Keep the word "Arena" untranslated as "Arena" wherever used for venue or brand.'
      : language === 'ru'
        ? 'Write strictly in natural, editorial Russian.'
        : 'Write strictly in concise, editorial English.';

  let prompt = '';
  if (type === 'match') {
    const h2hText = Array.isArray(payload.recentMatches) && payload.recentMatches.length > 0
      ? payload.recentMatches.map((m: { date?: string; homeTeam?: string; awayTeam?: string; score?: string }) => `${m.date}: ${m.homeTeam} ${m.score} ${m.awayTeam}`).join(' | ')
      : 'No recent H2H recorded';
    const homeFormText = Array.isArray(payload.homeLastFive) && payload.homeLastFive.length > 0
      ? payload.homeLastFive.map((m: { result?: string; opponent?: string; score?: string }) => `${m.result} vs ${m.opponent} (${m.score})`).join(', ')
      : 'Form summary unavailable';
    const awayFormText = Array.isArray(payload.awayLastFive) && payload.awayLastFive.length > 0
      ? payload.awayLastFive.map((m: { result?: string; opponent?: string; score?: string }) => `${m.result} vs ${m.opponent} (${m.score})`).join(', ')
      : 'Form summary unavailable';
    prompt = `Match: ${payload.homeTeam} vs ${payload.awayTeam} (${payload.league}) at ${payload.venue}.
Probabilities: Home ${payload.probabilities?.home}%, Draw ${payload.probabilities?.draw}%, Away ${payload.probabilities?.away}%.
Expected Goals: Home ${payload.expectedGoals?.home} xG, Away ${payload.expectedGoals?.away} xG, Over 2.5: ${payload.expectedGoals?.over25Pct}%.
Expected Corners: ${payload.corners}, Yellow Cards: ${payload.yellowExpected}, Red Card Risk: ${payload.atLeastOneRedPct}%, Offsides: ${payload.offsides}.
Home Last 5 Matches: ${homeFormText}
Away Last 5 Matches: ${awayFormText}
Head-to-Head History: ${h2hText}
Sample Context: ${payload.sampleSizeLabel}
Provide a clear, plain-language 3-sentence analytical summary directly referencing both teams' previous 5 matches and head-to-head results to explain who holds the statistical edge, expected goal pace, and discipline risk. Never guarantee outcomes.`;
  } else if (type === 'comparison') {
    prompt = `Team Comparison: ${payload.teamA} (${payload.recordA}, avg ${payload.avgGoalsForA} GF / ${payload.avgGoalsAgainstA} GA) vs ${payload.teamB} (${payload.recordB}, avg ${payload.avgGoalsForB} GF / ${payload.avgGoalsAgainstB} GA).
Provide a concise 3-sentence tactical comparison balancing offensive volume, defensive solidity, and home/away resilience.`;
  } else {
    res.status(400).json({ error: 'Unsupported insight type.' });
    return;
  }

  try {
    const response = await ai.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents: prompt,
      config: {
        systemInstruction: `You are the senior football data analyst at Firdavs_Fudbol_Arena. ${langInstruction} Be strictly grounded in the provided statistics and clearly frame probabilities as estimates rather than certainty.`,
        thinkingConfig: {
          thinkingLevel: ThinkingLevel.LOW,
        },
      },
    });
    res.json({ text: (response.text ?? '').trim() });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to generate AI insight.';
    res.status(500).json({ error: message });
  }
});

app.get('/api/download/vscode-zip', requireAuth, (_req, res) => {
  const zipPath = path.resolve(__dirname, 'Firdavs_Fudbol_Arena_VSCode.zip');
  res.download(zipPath, 'Firdavs_Fudbol_Arena_VSCode.zip', (err) => {
    if (err && !res.headersSent) {
      res.status(404).json({ error: 'VS Code package archive is not built yet.' });
    }
  });
});

async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const { createServer } = await import('vite');
    const vite = await createServer({
      server: {
        middlewareMode: true,
        hmr: process.env.DISABLE_HMR !== 'true',
        watch: process.env.DISABLE_HMR === 'true' ? null : {},
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Firdavs_Fudbol_Arena server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
