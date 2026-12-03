// notes-app.jsx — private local scratchpad
const { useCallback, useEffect, useMemo, useRef, useState } = React;

// Access control is enforced by nginx (auth_request against the backend
// session cookie). This script is only served to authenticated sessions.
const STORE_KEY = 'ej_notes';          // legacy plaintext store, migrated then removed
const ENC_STORE_KEY = 'ej_notes_enc';  // {v, iv, ct} AES-GCM ciphertext of the notes array
const SESSION_KEY = 'ej_notes_key';    // raw AES key from credential-app.jsx (sessionStorage)
const THEME_KEY = 'ej_theme';

function redirectToCredential() {
  location.replace('/credential?service=notes');
}

async function signOut() {
  try { sessionStorage.removeItem(SESSION_KEY); } catch (e) {}
  try { await fetch('/notes/api/logout', { method: 'POST', credentials: 'same-origin' }); } catch (e) {}
  redirectToCredential();
}

/* ───────── encryption at rest ───────── */
function toB64(buf) {
  const b = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
  return btoa(s);
}
const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

let notesKey = null;

async function loadKey() {
  const raw = sessionStorage.getItem(SESSION_KEY);
  if (!raw) return null;
  return crypto.subtle.importKey('raw', fromB64(raw), 'AES-GCM', false, ['encrypt', 'decrypt']);
}

async function encryptNotes(notes) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, notesKey,
    new TextEncoder().encode(JSON.stringify(notes)));
  return JSON.stringify({ v: 1, iv: toB64(iv), ct: toB64(ct) });
}

async function decryptNotes(blob) {
  const { iv, ct } = JSON.parse(blob);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(iv) }, notesKey, fromB64(ct));
  const parsed = JSON.parse(new TextDecoder().decode(pt));
  return Array.isArray(parsed) ? parsed.filter((n) => n && n.id) : [];
}

function Ico({ d, size = 16, sw = 1.7, className }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
      {d.split('|').map((p, i) => <path key={i} d={p} />)}
    </svg>
  );
}

const IC = {
  pin: 'M12 17v5|M5 17h14|M8 3h8l-1 8 3 3v3H6v-3l3-3-1-8z',
  sun: 'M12 4V2|M12 22v-2|M4 12H2|M22 12h-2|M5 5l-1.4-1.4|M20.4 20.4 19 19|M5 19l-1.4 1.4|M20.4 3.6 19 5|M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8z',
  moon: 'M21 12.8A8.6 8.6 0 1 1 11.2 3 6.7 6.7 0 0 0 21 12.8z',
};

function uuidv4() {
  if (window.crypto && window.crypto.randomUUID) return window.crypto.randomUUID();
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
    const r = Math.random() * 16 | 0;
    const v = c === 'x' ? r : (r & 0x3 | 0x8);
    return v.toString(16);
  });
}

// Reads the pre-encryption plaintext store (only used once, for migration).
function loadLegacyNotes() {
  try {
    const raw = localStorage.getItem(STORE_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.filter((n) => n && n.id) : [];
  } catch (e) {
    try {
      const raw = localStorage.getItem(STORE_KEY);
      if (raw && !localStorage.getItem(STORE_KEY + '_corrupt_latest')) {
        const key = STORE_KEY + '_corrupt_' + new Date().toISOString();
        localStorage.setItem(key, raw);
        localStorage.setItem(STORE_KEY + '_corrupt_latest', key);
      }
    } catch (_e) {}
    return [];
  }
}

// Writes are queued so an older snapshot can never land after a newer one.
// The returned promise rejects if this write fails (e.g. storage quota);
// a failure does not block later writes.
let writeQueue = Promise.resolve();
function persistNotes(notes) {
  writeQueue = writeQueue
    .catch(() => {})
    .then(() => encryptNotes(notes))
    .then((blob) => localStorage.setItem(ENC_STORE_KEY, blob));
  return writeQueue;
}

function mergeDraft(notes, draft) {
  if (!draft || !draft.id) return notes;
  const now = new Date().toISOString();
  const saved = { ...draft, updatedAt: now };
  return notes.some((n) => n.id === saved.id)
    ? notes.map((n) => n.id === saved.id ? saved : n)
    : [saved, ...notes];
}

function noteTitle(note) {
  return (note.title || '').trim() || 'Untitled';
}

function wordCount(text) {
  return (text || '').trim().split(/\s+/).filter(Boolean).length;
}

function relativeTime(iso) {
  if (!iso) return 'just now';
  const ms = Date.now() - new Date(iso).getTime();
  if (!Number.isFinite(ms) || ms < 45000) return 'just now';
  const mins = Math.floor(ms / 60000);
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d ago`;
  return new Date(iso).toLocaleDateString('en-CA');
}

function savedTime(iso) {
  if (!iso) return 'not saved';
  return `last saved ${relativeTime(iso)}`;
}

function useClock() {
  const [t, setT] = useState('');
  useEffect(() => {
    const fmt = () => {
      const d = new Date();
      const kst = d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', hour12: false, timeZone: 'Asia/Seoul' });
      const utc = d.toLocaleTimeString('en-GB', { hour12: false, timeZone: 'UTC' });
      setT(`${kst} KST · ${utc} UTC`);
    };
    fmt();
    const id = setInterval(fmt, 1000);
    return () => clearInterval(id);
  }, []);
  return t;
}

function App({ initialNotes }) {
  const [theme, setTheme] = useState(() => {
    try {
      const saved = localStorage.getItem(THEME_KEY);
      return saved === 'light' || saved === 'dark' ? saved : 'dark';
    } catch (e) {
      return 'dark';
    }
  });
  const [notes, setNotes] = useState(initialNotes);
  const [selectedId, setSelectedId] = useState(() => initialNotes[0]?.id || null);
  const [query, setQuery] = useState('');
  const [draft, setDraft] = useState(null);
  const [saveState, setSaveState] = useState('idle');
  const [deleteConfirm, setDeleteConfirm] = useState(false);
  const [shown, setShown] = useState(false);
  const saveTimer = useRef(null);
  const savedFlashTimer = useRef(null);
  const editSeq = useRef(0); // bumped on every edit; a write reports "saved" only if no edit followed it
  const latestNotes = useRef(notes);
  const latestDraft = useRef(draft);
  const latestSaveState = useRef(saveState);
  const titleRef = useRef(null);
  const clock = useClock();

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    try { localStorage.setItem(THEME_KEY, theme); } catch (e) {}
  }, [theme]);

  useEffect(() => {
    const id = requestAnimationFrame(() => setShown(true));
    return () => cancelAnimationFrame(id);
  }, []);

  const sortedNotes = useMemo(() => {
    return [...notes].sort((a, b) => {
      if (!!a.pinned !== !!b.pinned) return a.pinned ? -1 : 1;
      return new Date(b.updatedAt || b.createdAt || 0) - new Date(a.updatedAt || a.createdAt || 0);
    });
  }, [notes]);

  const filteredNotes = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return sortedNotes;
    return sortedNotes.filter((n) => `${n.title || ''}\n${n.body || ''}`.toLowerCase().includes(q));
  }, [query, sortedNotes]);

  const selected = useMemo(() => notes.find((n) => n.id === selectedId) || null, [notes, selectedId]);

  useEffect(() => {
    setDraft(selected ? { ...selected } : null);
    setDeleteConfirm(false);
    setSaveState('idle');
    clearTimeout(saveTimer.current);
  }, [selectedId]);

  useEffect(() => {
    if (!selected && notes.length) setSelectedId(sortedNotes[0].id);
  }, [notes, selected, sortedNotes]);

  useEffect(() => { latestNotes.current = notes; }, [notes]);
  useEffect(() => { latestDraft.current = draft; }, [draft]);
  useEffect(() => { latestSaveState.current = saveState; }, [saveState]);

  const flashSaved = () => {
    setSaveState('saved');
    clearTimeout(savedFlashTimer.current);
    savedFlashTimer.current = setTimeout(() => setSaveState('idle'), 1300);
  };

  const saveFailed = (e) => {
    console.error('notes: save failed', e);
    clearTimeout(savedFlashTimer.current);
    setSaveState('error');
  };

  const commitDraft = useCallback((nextDraft) => {
    setNotes((prev) => {
      const next = mergeDraft(prev, nextDraft);
      const saved = next.find((n) => n.id === nextDraft.id) || nextDraft;
      // A newer edit may be pending by the time this write lands; only the
      // write for the latest draft may report "saved".
      const seq = editSeq.current;
      persistNotes(next).then(() => {
        if (editSeq.current === seq) flashSaved();
      }, saveFailed);
      latestNotes.current = next;
      latestDraft.current = saved;
      setDraft(saved);
      return next;
    });
  }, []);

  const scheduleSave = useCallback((nextDraft) => {
    setDraft(nextDraft);
    setDeleteConfirm(false);
    editSeq.current += 1;
    setSaveState('pending');
    clearTimeout(saveTimer.current);
    saveTimer.current = setTimeout(() => commitDraft(nextDraft), 800);
  }, [commitDraft]);

  useEffect(() => {
    const flushPending = () => {
      if (latestSaveState.current !== 'pending' || !latestDraft.current) return;
      const next = mergeDraft(latestNotes.current, latestDraft.current);
      // ponytail: encryption is async, so this is best-effort if the tab is
      // torn down before it resolves. visibilitychange fires earliest.
      persistNotes(next).catch((e) => console.error('notes: save failed', e));
      latestNotes.current = next;
      latestSaveState.current = 'saved';
    };
    const onHidden = () => { if (document.visibilityState === 'hidden') flushPending(); };
    document.addEventListener('visibilitychange', onHidden);
    window.addEventListener('pagehide', flushPending);
    window.addEventListener('beforeunload', flushPending);
    return () => {
      flushPending();
      document.removeEventListener('visibilitychange', onHidden);
      window.removeEventListener('pagehide', flushPending);
      window.removeEventListener('beforeunload', flushPending);
      clearTimeout(saveTimer.current);
      clearTimeout(savedFlashTimer.current);
    };
  }, []);

  const createNote = useCallback(() => {
    if (draft && saveState === 'pending') commitDraft(draft);
    clearTimeout(saveTimer.current);
    const now = new Date().toISOString();
    const note = {
      id: uuidv4(),
      title: '',
      body: '',
      pinned: false,
      createdAt: now,
      updatedAt: now,
    };
    setNotes((prev) => {
      const next = [note, ...prev];
      persistNotes(next).catch(saveFailed);
      return next;
    });
    setSelectedId(note.id);
    setDraft(note);
    setSaveState('saved');
    requestAnimationFrame(() => titleRef.current?.focus());
  }, [commitDraft, draft, saveState]);

  const selectNote = (id) => {
    if (id === selectedId) return;
    if (draft && saveState === 'pending') commitDraft(draft);
    setSelectedId(id);
  };

  const updateDraft = (patch) => {
    if (!draft) return;
    scheduleSave({ ...draft, ...patch });
  };

  const togglePin = () => {
    if (!draft) return;
    const next = { ...draft, pinned: !draft.pinned };
    clearTimeout(saveTimer.current);
    commitDraft(next);
  };

  const deleteNote = () => {
    if (!draft) return;
    if (!deleteConfirm) {
      setDeleteConfirm(true);
      return;
    }
    clearTimeout(saveTimer.current);
    setNotes((prev) => {
      const next = prev.filter((n) => n.id !== draft.id);
      persistNotes(next).catch(saveFailed);
      const fallback = [...next].sort((a, b) => {
        if (!!a.pinned !== !!b.pinned) return a.pinned ? -1 : 1;
        return new Date(b.updatedAt || b.createdAt || 0) - new Date(a.updatedAt || a.createdAt || 0);
      })[0];
      setSelectedId(fallback?.id || null);
      return next;
    });
    setDraft(null);
    setDeleteConfirm(false);
  };

  const toggleTheme = () => setTheme(theme === 'dark' ? 'light' : 'dark');

  return (
    <>
      <div className="topbar">
        <div className="topbar-inner">
          <span className="dot"></span>
          <a className="brand" href="/">EUISUH.JEONG</a>
          <nav className="nav">
            <a href="/#about">about</a>
            <a href="/#now">now</a>
            <a href="/#experience">work</a>
            <a href="/#projects">projects</a>
            <a href="/#publications">papers</a>
            <a href="/#writing">writing</a>
            <a href="/#gallery">places</a>
            <a href="/#contact">contact</a>
            <a href="/console">console</a>
          </nav>
          <button className="mini-btn" onClick={signOut} title="Sign out and forget the key in this tab">lock</button>
          <button className="theme-toggle" onClick={toggleTheme}
            title={theme === 'dark' ? 'Light mode' : 'Dark mode'}
            aria-label={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}>
            <Ico d={theme === 'dark' ? IC.sun : IC.moon} size={14} sw={1.6} />
          </button>
          <span className="clock">{clock}</span>
        </div>
      </div>

      <main className={'wrap reveal' + (shown ? ' in' : '')}>
        <section className="hero">
          <div className="kicker">private workspace</div>
          <h1><span className="accent">Notes</span>.<br/><span className="ser">capture, search, pin</span>.</h1>
          <p className="lede"><b>Local scratchpad</b> for quick markdown-ish notes, encrypted and stored on this browser.</p>
        </section>

        <input
          className="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="search notes"
          aria-label="Search notes"
        />

        <section className="notes-shell">
          <aside className="note-list" aria-label="Notes list">
            <button className="new-note" onClick={createNote}>+ new note</button>
            {notes.length === 0 ? (
              <div className="empty">No notes yet. Press [+ new note] to start.</div>
            ) : filteredNotes.length === 0 ? (
              <div className="empty">No matching notes.</div>
            ) : filteredNotes.map((note) => (
              <button
                key={note.id}
                className={'note-row' + (note.id === selectedId ? ' active' : '') + (note.pinned ? ' pinned' : '')}
                onClick={() => selectNote(note.id)}>
                <span>
                  <span className="note-title">{noteTitle(note)}</span>
                  <span className="note-time">{relativeTime(note.updatedAt)}</span>
                </span>
                <Ico d={IC.pin} size={15} className="pin" />
              </button>
            ))}
          </aside>

          {draft ? (
            <article className="editor" aria-label="Note editor">
              <input
                ref={titleRef}
                className="title-input"
                value={draft.title}
                onChange={(e) => updateDraft({ title: e.target.value })}
                placeholder="Untitled"
                aria-label="Note title"
              />
              <textarea
                className="body-input"
                value={draft.body}
                onChange={(e) => updateDraft({ body: e.target.value })}
                placeholder="Write here..."
                aria-label="Note body"
              />
              <footer className="editor-foot">
                <button className={'mini-btn' + (draft.pinned ? ' active' : '')} onClick={togglePin}>
                  {draft.pinned ? 'pinned' : 'pin'}
                </button>
                <button className={'mini-btn danger' + (deleteConfirm ? ' confirm' : '')} onClick={deleteNote}>
                  {deleteConfirm ? 'confirm delete' : 'delete'}
                </button>
                <span className="foot-spacer"></span>
                <span>{wordCount(draft.body)} words</span>
                <span className={'save-state ' + saveState}>{saveState === 'pending' ? 'saving...' : saveState === 'saved' ? 'saved' : saveState === 'error' ? 'save failed' : savedTime(draft.updatedAt)}</span>
              </footer>
            </article>
          ) : (
            <div className="blank-editor">No notes yet. Press [+ new note] to start.</div>
          )}
        </section>
      </main>
    </>
  );
}

function Locked({ title = 'could not be decrypted', message }) {
  return (
    <main className="wrap reveal in">
      <section className="hero">
        <div className="kicker">locked</div>
        <h1><span className="accent">Notes</span> {title}.</h1>
        <p className="lede">{message} Stored notes were left untouched.</p>
        <button className="mini-btn" onClick={signOut}>sign out</button>
      </section>
    </main>
  );
}

async function boot() {
  const root = ReactDOM.createRoot(document.getElementById('root'));
  try {
    notesKey = await loadKey();
  } catch (e) {
    notesKey = null;
  }
  // Server session is valid (nginx served this file) but this tab has no key:
  // the passphrase must be entered again to derive it.
  if (!notesKey) { redirectToCredential(); return; }

  const blob = localStorage.getItem(ENC_STORE_KEY);
  let notes;
  if (blob) {
    try {
      notes = await decryptNotes(blob);
    } catch (e) {
      root.render(<Locked message="The passphrase does not match the one these notes were encrypted with, or the data is corrupt." />);
      return;
    }
  } else {
    // One-time migration of plaintext notes. Remove the plaintext only after
    // the ciphertext is written and round-trips.
    // Editing stays blocked until migration succeeds, so plaintext is never
    // left behind next to ciphertext.
    notes = loadLegacyNotes();
    if (localStorage.getItem(STORE_KEY) !== null) {
      try {
        await persistNotes(notes);
        const check = await decryptNotes(localStorage.getItem(ENC_STORE_KEY));
        if (check.length !== notes.length) throw new Error('round-trip mismatch');
        localStorage.removeItem(STORE_KEY);
      } catch (e) {
        console.error('notes: migration failed; plaintext kept', e);
        try { localStorage.removeItem(ENC_STORE_KEY); } catch (_e) {}
        root.render(<Locked title="could not be encrypted" message="Existing plaintext notes could not be encrypted (storage full or unavailable). Editing is disabled; reload to retry." />);
        return;
      }
    }
  }
  root.render(<App initialNotes={notes} />);
}

boot();
