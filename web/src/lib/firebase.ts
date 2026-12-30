import { initializeApp, type FirebaseApp } from "firebase/app";
import {
  getAuth,
  getRedirectResult,
  GithubAuthProvider,
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
  signInWithRedirect,
  signOut,
  type Auth,
  type User,
} from "firebase/auth";
import {
  collection,
  getFirestore,
  limit,
  onSnapshot,
  orderBy,
  query,
  Timestamp,
  where,
  type Firestore,
} from "firebase/firestore";

export interface AuthUser {
  uid: string;
  displayName: string;
  email: string | null;
  photoURL: string | null;
  isDemo: boolean;
}

const DEMO_USER: AuthUser = {
  uid: "local-demo",
  displayName: "Local Demo",
  email: "demo@localhost",
  photoURL: null,
  isDemo: true,
};

const firebaseConfig = {
  apiKey: import.meta.env.VITE_FIREBASE_API_KEY as string | undefined,
  authDomain: import.meta.env.VITE_FIREBASE_AUTH_DOMAIN as string | undefined,
  projectId: (import.meta.env.VITE_FIREBASE_PROJECT_ID as string | undefined) || "personal-use-d8775",
  storageBucket: import.meta.env.VITE_FIREBASE_STORAGE_BUCKET as string | undefined,
  messagingSenderId: import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID as string | undefined,
  appId: import.meta.env.VITE_FIREBASE_APP_ID as string | undefined,
};

export const isFirebaseConfigured = Boolean(firebaseConfig.apiKey && firebaseConfig.apiKey.trim());

let app: FirebaseApp | null = null;
let auth: Auth | null = null;
let db: Firestore | null = null;

if (isFirebaseConfigured) {
  try {
    app = initializeApp(firebaseConfig);
    auth = getAuth(app);
    db = getFirestore(app);
    void getRedirectResult(auth).catch(() => {
      // Redirect sign-in errors are surfaced through friendlyAuthError on explicit action
    });
  } catch {
    app = null;
    auth = null;
    db = null;
  }
}

export function isSafeRedirectPath(path: string | null): string {
  if (!path) return "/app";
  const trimmed = path.trim();
  if (!trimmed.startsWith("/") || trimmed.startsWith("//")) {
    return "/app";
  }
  return trimmed;
}

export function friendlyAuthError(err: unknown): string {
  if (err && typeof err === "object" && "code" in err) {
    const code = String((err as { code?: unknown }).code || "");
    if (code === "auth/popup-closed-by-user" || code === "auth/cancelled-popup-request") {
      return "Sign-in was cancelled. Click the button again when you are ready.";
    }
    if (code === "auth/account-exists-with-different-credential") {
      return "An account already exists with a different sign-in method. Try signing in with that provider.";
    }
    if (code === "auth/network-request-failed") {
      return "Network issue while signing in. Please check your connection and try again.";
    }
    if (code === "auth/too-many-requests") {
      return "Too many sign-in attempts. Please wait a moment and try again.";
    }
    if (code === "auth/unauthorized-domain") {
      return "This domain is not authorized for Firebase sign-in. Add it in Firebase Console -> Authentication -> Settings -> Authorized domains.";
    }
    if (code === "auth/operation-not-allowed") {
      return "This sign-in provider is disabled in Firebase Authentication.";
    }
  }
  return "Could not complete sign-in. Please try again.";
}

function mapFirebaseUser(user: User): AuthUser {
  return {
    uid: user.uid,
    displayName: user.displayName || user.email || "Developer",
    email: user.email,
    photoURL: user.photoURL,
    isDemo: false,
  };
}

export function onAuthChange(callback: (user: AuthUser | null) => void): () => void {
  if (!isFirebaseConfigured || !auth) {
    callback(DEMO_USER);
    return () => {};
  }
  return onAuthStateChanged(auth, (firebaseUser) => {
    callback(firebaseUser ? mapFirebaseUser(firebaseUser) : null);
  });
}

let authPopupInFlight = false;

export async function signInWithGithub(): Promise<AuthUser | null> {
  if (!isFirebaseConfigured || !auth) {
    return DEMO_USER;
  }
  if (authPopupInFlight) {
    return null;
  }
  authPopupInFlight = true;
  const provider = new GithubAuthProvider();
  provider.addScope("read:user");
  try {
    const cred = await signInWithPopup(auth, provider);
    return mapFirebaseUser(cred.user);
  } catch (err) {
    const code =
      err && typeof err === "object" && "code" in err
        ? String((err as { code?: unknown }).code || "")
        : "";
    if (code === "auth/popup-blocked") {
      await signInWithRedirect(auth, provider);
      return null;
    }
    throw err;
  } finally {
    authPopupInFlight = false;
  }
}

export async function signInWithGoogle(): Promise<AuthUser | null> {
  if (!isFirebaseConfigured || !auth) {
    return DEMO_USER;
  }
  if (authPopupInFlight) {
    return null;
  }
  authPopupInFlight = true;
  const provider = new GoogleAuthProvider();
  try {
    const cred = await signInWithPopup(auth, provider);
    return mapFirebaseUser(cred.user);
  } catch (err) {
    const code =
      err && typeof err === "object" && "code" in err
        ? String((err as { code?: unknown }).code || "")
        : "";
    if (code === "auth/popup-blocked") {
      await signInWithRedirect(auth, provider);
      return null;
    }
    throw err;
  } finally {
    authPopupInFlight = false;
  }
}

export async function signOutUser(): Promise<void> {
  if (!isFirebaseConfigured || !auth) {
    return;
  }
  await signOut(auth);
}

export async function getCurrentIdToken(): Promise<string> {
  if (!isFirebaseConfigured || !auth) {
    return "dev-user:local-demo";
  }
  const current = auth.currentUser;
  if (!current) {
    return "dev-user:local-demo";
  }
  try {
    return await current.getIdToken();
  } catch {
    return "dev-user:local-demo";
  }
}

function toIsoString(val: unknown): string {
  if (val instanceof Timestamp) {
    return val.toDate().toISOString();
  }
  if (typeof val === "string") {
    return val;
  }
  if (val && typeof val === "object" && "seconds" in val) {
    const secs = (val as { seconds: number }).seconds;
    return new Date(secs * 1000).toISOString();
  }
  return new Date().toISOString();
}

export interface FirestoreRunDoc {
  run_id: string;
  repo: string;
  pr_number: number;
  pr_title: string;
  pr_author?: string;
  pr_url?: string;
  head_sha: string;
  status: string;
  verdict?: string;
  summary_headline?: string;
  risk_score?: number;
  policy_locked?: boolean;
  sandbox_ran?: boolean;
  fixture_name?: string;
  created_at: string;
  updated_at?: string;
  duration_ms?: number;
}

/**
 * Subscribe to `pr_runs` via Firestore `onSnapshot` when Firebase is configured.
 * Automatically falls back to the provided REST loader if Firebase is unconfigured
 * or if the Firestore listener encounters an error (e.g. missing index or offline).
 */
export function subscribeToPrRuns(
  uid: string | null,
  handlers: {
    onDocs: (docs: FirestoreRunDoc[]) => void;
    onFallback: () => Promise<void>;
  },
): () => void {
  if (!isFirebaseConfigured || !db || !uid) {
    void handlers.onFallback();
    const timer = window.setInterval(() => {
      void handlers.onFallback();
    }, 5000);
    return () => window.clearInterval(timer);
  }

  let fallbackTimer: number | null = null;
  const startFallback = () => {
    void handlers.onFallback();
    if (fallbackTimer === null) {
      fallbackTimer = window.setInterval(() => {
        void handlers.onFallback();
      }, 5000);
    }
  };

  try {
    const q = query(
      collection(db, "pr_runs"),
      where("member_uids", "array-contains", uid),
      orderBy("created_at", "desc"),
      limit(50),
    );

    const unsubscribe = onSnapshot(
      q,
      (snapshot) => {
        if (snapshot.empty) {
          // Also fetch REST in case runs exist in local SQLite/Control Plane
          void handlers.onFallback();
          return;
        }
        const docs: FirestoreRunDoc[] = snapshot.docs.map((doc) => {
          const d = doc.data();
          return {
            run_id: String(d.run_id || doc.id),
            repo: String(d.repo || d.repository_full_name || "local/pr-submission"),
            pr_number: typeof d.pr_number === "number" ? d.pr_number : 0,
            pr_title: String(d.pr_title || "Pull Request Check"),
            pr_author: typeof d.pr_author === "string" ? d.pr_author : undefined,
            pr_url: typeof d.pr_url === "string" ? d.pr_url : undefined,
            head_sha: String(d.head_sha || "0000000"),
            status: String(d.status || "queued"),
            verdict: typeof d.verdict === "string" ? d.verdict : undefined,
            summary_headline:
              typeof d.summary_headline === "string" ? d.summary_headline : undefined,
            risk_score: typeof d.risk_score === "number" ? d.risk_score : undefined,
            policy_locked: Boolean(d.policy_locked),
            sandbox_ran: typeof d.sandbox_ran === "boolean" ? d.sandbox_ran : undefined,
            fixture_name: typeof d.fixture_name === "string" ? d.fixture_name : undefined,
            created_at: toIsoString(d.created_at),
            updated_at: d.updated_at ? toIsoString(d.updated_at) : undefined,
            duration_ms: typeof d.duration_ms === "number" ? d.duration_ms : undefined,
          };
        });
        handlers.onDocs(docs);
      },
      (err) => {
        console.warn("Firestore onSnapshot error, falling back to REST API:", err);
        startFallback();
      },
    );

    return () => {
      unsubscribe();
      if (fallbackTimer !== null) {
        window.clearInterval(fallbackTimer);
      }
    };
  } catch (err) {
    console.warn("Firestore query setup failed, falling back to REST API:", err);
    startFallback();
    return () => {
      if (fallbackTimer !== null) {
        window.clearInterval(fallbackTimer);
      }
    };
  }
}
