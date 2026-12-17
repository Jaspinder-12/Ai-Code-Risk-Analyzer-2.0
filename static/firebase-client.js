import { initializeApp } from 'https://www.gstatic.com/firebasejs/11.6.1/firebase-app.js';
import {
  getAuth,
  GoogleAuthProvider,
  signInWithPopup,
  signOut,
  onAuthStateChanged,
} from 'https://www.gstatic.com/firebasejs/11.6.1/firebase-auth.js';
import {
  getFirestore,
  doc,
  getDoc,
  getDocFromServer,
  setDoc,
  updateDoc,
  deleteDoc,
  collection,
  query,
  where,
  limit,
  onSnapshot,
  serverTimestamp,
} from 'https://www.gstatic.com/firebasejs/11.6.1/firebase-firestore.js';
import {
  getAnalytics,
  isSupported as isAnalyticsSupported,
} from 'https://www.gstatic.com/firebasejs/11.6.1/firebase-analytics.js';

export const OperationType = Object.freeze({
  CREATE: 'create',
  UPDATE: 'update',
  DELETE: 'delete',
  LIST: 'list',
  GET: 'get',
  WRITE: 'write',
});

let app = null;
let auth = null;
let db = null;
let analytics = null;
let firebaseConfig = null;
let currentUser = null;
let profileEnsuredUid = null;
let unsubscribeScans = null;
let cloudScans = [];
let firestoreAvailable = true;
let firestoreNoticeShown = false;

function randomIdSuffix(length = 6) {
  const buf = new Uint32Array(2);
  globalThis.crypto.getRandomValues(buf);
  return (buf[0].toString(36).padStart(7, '0') + buf[1].toString(36).padStart(7, '0')).slice(0, length);
}

function handleFirestoreError(error, operationType, path) {
  const errMsg = error instanceof Error ? error.message : String(error);
  const errInfo = {
    error: errMsg,
    authInfo: {
      userId: auth && auth.currentUser ? auth.currentUser.uid : null,
      email: auth && auth.currentUser ? auth.currentUser.email : null,
      emailVerified: auth && auth.currentUser ? auth.currentUser.emailVerified : null,
      isAnonymous: auth && auth.currentUser ? auth.currentUser.isAnonymous : null,
      tenantId: auth && auth.currentUser ? auth.currentUser.tenantId : null,
      providerInfo:
        auth && auth.currentUser && Array.isArray(auth.currentUser.providerData)
          ? auth.currentUser.providerData.map((provider) => ({
              providerId: provider.providerId,
              email: provider.email,
            }))
          : [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));

  const errCode = error && typeof error === 'object' && 'code' in error ? String(error.code) : '';
  if (errMsg.includes('Quota exceeded') || errCode === 'resource-exhausted') {
    const upgradeUrl =
      firebaseConfig && firebaseConfig.projectId
        ? 'https://console.firebase.google.com/project/' +
          encodeURIComponent(firebaseConfig.projectId) +
          '/firestore/databases/' +
          encodeURIComponent(firebaseConfig.firestoreDatabaseId || '(default)') +
          '/data?openUpgradeDialog=true'
        : '';
    showFirebaseNotice(
      'Cloud sync quota reached for today. Local scan history remains active. ',
      upgradeUrl,
      upgradeUrl ? 'View Quota & Upgrade' : ''
    );
  } else if (errCode === 'permission-denied' || errMsg.includes('Missing or insufficient permissions')) {
    showFirebaseNotice('Cloud sync permission denied. Check Firestore security rules or sign in again.');
  } else if (errCode === 'unavailable' || errMsg.includes('the client is offline')) {
    showFirebaseNotice('Cloud sync temporarily unavailable offline. Scans are still saved locally.');
  }
  throw new Error(JSON.stringify(errInfo));
}

function showFirebaseNotice(message, linkUrl, linkLabel) {
  if (typeof window.showWorkbenchNotice === 'function') {
    window.showWorkbenchNotice(message, linkUrl, linkLabel);
  }
}

function stripUndefinedDeep(value) {
  if (Array.isArray(value)) {
    return value.map(stripUndefinedDeep).filter((v) => v !== undefined);
  }
  if (value && typeof value === 'object') {
    const clean = {};
    for (const [k, v] of Object.entries(value)) {
      if (v !== undefined) {
        clean[k] = stripUndefinedDeep(v);
      }
    }
    return clean;
  }
  return value;
}

function clampString(val, maxLen, fallback = '') {
  const str = String(val ?? fallback);
  return str.length > maxLen ? str.slice(0, maxLen) : str;
}

function buildResultMap(result) {
  const vulns = Array.isArray(result && result.vulnerabilities)
    ? result.vulnerabilities.slice(0, 200).map((v) => stripUndefinedDeep(v))
    : [];
  const allowedRiskLevels = ['Critical', 'High', 'Medium', 'Low', 'Info', 'Unknown'];
  const rawRisk = clampString(result && result.risk_level, 32, 'Unknown');
  const riskLevel = allowedRiskLevels.includes(rawRisk) ? rawRisk : 'Unknown';

  const map = {
    status: clampString((result && result.status) || 'success', 32, 'success'),
    risk_level: riskLevel,
    vulnerabilities: vulns,
  };
  if (typeof result?.confidence_score === 'number' && Number.isFinite(result.confidence_score)) {
    map.confidence_score = result.confidence_score;
  }
  if (result?.provider) {
    map.provider = clampString(result.provider, 120);
  }
  if (result?.language) {
    map.language = clampString(result.language, 64);
  }
  if (result?.risk_explanation) {
    map.risk_explanation = clampString(result.risk_explanation, 1000);
  }
  if (result?.note) {
    map.note = clampString(result.note, 500);
  }
  if (result?.summary && typeof result.summary === 'object') {
    map.summary = stripUndefinedDeep(result.summary);
  }
  if (result?.registry_version) {
    map.registry_version = clampString(result.registry_version, 64);
  }
  return map;
}

function notifyFirestoreSetupNeeded() {
  if (firestoreNoticeShown) return;
  firestoreNoticeShown = true;
  const projectId = firebaseConfig && firebaseConfig.projectId ? String(firebaseConfig.projectId) : '';
  const consoleUrl = projectId
    ? 'https://console.firebase.google.com/project/' + encodeURIComponent(projectId) + '/firestore'
    : '';
  showFirebaseNotice(
    'Cloud Firestore is not enabled yet for project "' +
      (projectId || 'configured Firebase project') +
      '". Create the (default) Firestore database to enable cloud sync — local analysis and history remain active. ',
    consoleUrl,
    consoleUrl ? 'Open Firestore Console' : ''
  );
}

async function testConnection() {
  if (!db) return;
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
    firestoreAvailable = true;
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    if (msg.includes('the client is offline') || msg.includes('Failed to get document')) {
      firestoreAvailable = false;
    }
  }
}

async function ensureUserProfile(user) {
  if (!db || !firestoreAvailable || !user || !user.uid) return;
  const uid = user.uid;
  if (profileEnsuredUid === uid) return;

  const profilePath = `users/${uid}`;
  const profileRef = doc(db, 'users', uid);
  const displayName = clampString(user.displayName || 'Developer', 120);
  const photoURL = clampString(user.photoURL || '', 512);

  try {
    const snap = await getDoc(profileRef);
    if (!snap.exists()) {
      const createPayload = {
        uid,
        displayName,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      };
      if (photoURL) createPayload.photoURL = photoURL;
      await setDoc(profileRef, createPayload);
    } else {
      const updatePayload = {
        displayName,
        updatedAt: serverTimestamp(),
      };
      if (photoURL) updatePayload.photoURL = photoURL;
      await updateDoc(profileRef, updatePayload);
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, profilePath);
  }

  if (user.email) {
    const piiPath = `users/${uid}/private/info`;
    const piiRef = doc(db, 'users', uid, 'private', 'info');
    try {
      const piiSnap = await getDoc(piiRef);
      if (!piiSnap.exists()) {
        await setDoc(piiRef, {
          uid,
          email: clampString(user.email, 254),
          createdAt: serverTimestamp(),
          updatedAt: serverTimestamp(),
        });
      } else {
        await updateDoc(piiRef, {
          email: clampString(user.email, 254),
          updatedAt: serverTimestamp(),
        });
      }
    } catch (error) {
      handleFirestoreError(error, OperationType.WRITE, piiPath);
    }
  }

  profileEnsuredUid = uid;
}

function attachScansListener(user) {
  if (unsubscribeScans) {
    unsubscribeScans();
    unsubscribeScans = null;
  }
  if (!db || !firestoreAvailable || !user || !user.uid) {
    cloudScans = [];
    notifyCloudState();
    return;
  }

  const scansPath = `users/${user.uid}/scans`;
  const scansQuery = query(
    collection(db, 'users', user.uid, 'scans'),
    where('ownerId', '==', user.uid),
    limit(50)
  );

  unsubscribeScans = onSnapshot(
    scansQuery,
    (snapshot) => {
      cloudScans = snapshot.docs
        .map((d) => {
          const data = d.data();
          const createdIso =
            data.createdAt && typeof data.createdAt.toDate === 'function'
              ? data.createdAt.toDate().toISOString()
              : new Date().toISOString();
          return {
            id: d.id,
            source: 'cloud',
            timestamp: createdIso,
            language: data.language || 'Python',
            filePath: data.filePath || '',
            riskLevel: data.riskLevel || 'Unknown',
            vulnCount: typeof data.vulnCount === 'number' ? data.vulnCount : 0,
            confidencePct: typeof data.confidencePct === 'number' ? data.confidencePct : 0,
            provider: data.provider || 'AI Code Risk Analyzer Engine',
            codePreview: data.codePreview || 'Scan snippet',
            lineCount: typeof data.lineCount === 'number' ? data.lineCount : 1,
            code: data.code || '',
            result: data.resultMap || { risk_level: data.riskLevel || 'Unknown', vulnerabilities: [] },
          };
        })
        .sort((a, b) => (a.timestamp < b.timestamp ? 1 : a.timestamp > b.timestamp ? -1 : 0));
      notifyCloudState();
    },
    (error) => {
      handleFirestoreError(error, OperationType.LIST, scansPath);
    }
  );
}

function notifyCloudState() {
  if (typeof window.onFirebaseStateChanged === 'function') {
    window.onFirebaseStateChanged({
      ready: Boolean(app && auth && db),
      user: currentUser
        ? {
            uid: currentUser.uid,
            displayName: currentUser.displayName || 'Google User',
            email: currentUser.email || '',
            photoURL: currentUser.photoURL || '',
          }
        : null,
      scans: cloudScans,
    });
  }
}

export async function initFirebaseClient() {
  try {
    const resp = await fetch('/firebase-applet-config.json', { cache: 'no-store' });
    if (!resp.ok) {
      firebaseConfig = null;
      notifyCloudState();
      return;
    }
    const parsed = await resp.json();
    if (
      !parsed ||
      !parsed.apiKey ||
      !parsed.projectId ||
      parsed.projectId === 'remixed-project-id' ||
      parsed.projectId === 'YOUR_FIREBASE_PROJECT_ID'
    ) {
      firebaseConfig = null;
      notifyCloudState();
      return;
    }
    firebaseConfig = parsed;
    app = initializeApp(firebaseConfig);
    db =
      firebaseConfig.firestoreDatabaseId && firebaseConfig.firestoreDatabaseId !== '(default)'
        ? getFirestore(app, firebaseConfig.firestoreDatabaseId)
        : getFirestore(app);
    auth = getAuth(app);
    if (firebaseConfig.measurementId) {
      isAnalyticsSupported()
        .then((supported) => {
          if (supported) {
            analytics = getAnalytics(app);
          }
        })
        .catch(() => {});
    }

    await testConnection();

    onAuthStateChanged(auth, async (user) => {
      currentUser = user || null;
      if (currentUser) {
        try {
          await ensureUserProfile(currentUser);
          attachScansListener(currentUser);
        } catch (err) {
          console.error('Auth profile sync error:', err);
        }
      } else {
        profileEnsuredUid = null;
        attachScansListener(null);
      }
      notifyCloudState();
    });
  } catch (err) {
    console.error('Firebase initialization failed:', err);
    notifyCloudState();
  }
}

window.firebaseSignInWithGoogle = async function firebaseSignInWithGoogle() {
  if (!auth) {
    showFirebaseNotice('Cloud authentication is not configured for this environment. Local analysis and history remain fully available.');
    return;
  }
  const provider = new GoogleAuthProvider();
  provider.setCustomParameters({ prompt: 'select_account' });
  try {
    await signInWithPopup(auth, provider);
    if (!firestoreAvailable) {
      notifyFirestoreSetupNeeded();
    }
  } catch (err) {
    const code = err && typeof err === 'object' && 'code' in err ? String(err.code) : '';
    const msg = err instanceof Error ? err.message : String(err);
    if (code === 'auth/popup-closed-by-user' || msg.includes('popup-closed-by-user')) {
      return;
    }
    if (code === 'auth/unauthorized-domain' || msg.includes('unauthorized-domain')) {
      showFirebaseNotice('Sign-in blocked: add "' + window.location.hostname + '" to Firebase Authentication Authorized Domains.');
      return;
    }
    if (code === 'auth/popup-blocked' || msg.includes('popup-blocked')) {
      showFirebaseNotice('Google Sign-In popup was blocked by your browser. Please allow popups for this site and retry.');
      return;
    }
    if (code === 'auth/network-request-failed' || msg.includes('network-request-failed')) {
      showFirebaseNotice('Network error while contacting Google Sign-In. Check your connection and try again.');
      return;
    }
    showFirebaseNotice('Google Sign-In failed: ' + msg);
  }
};

window.firebaseSignOutUser = async function firebaseSignOutUser() {
  if (!auth) return;
  try {
    await signOut(auth);
  } catch (err) {
    console.error('Sign-out failed:', err);
  }
};

window.saveScanToFirestore = async function saveScanToFirestore(code, result, meta) {
  if (!db || !currentUser || !currentUser.uid || !code || !result) return false;
  if (!firestoreAvailable) {
    notifyFirestoreSetupNeeded();
    return false;
  }
  try {
    await ensureUserProfile(currentUser);
    const uid = currentUser.uid;
    const scanId = 'scan_' + Date.now() + '_' + randomIdSuffix(6);
    const scanPath = `users/${uid}/scans/${scanId}`;
    const trimmedCode = clampString(code, 50000);
    if (!trimmedCode) return false;

    const allowedRisk = ['Critical', 'High', 'Medium', 'Low', 'Info', 'Unknown'];
    const rawRisk = clampString(result.risk_level || 'Unknown', 32, 'Unknown');
    const riskLevel = allowedRisk.includes(rawRisk) ? rawRisk : 'Unknown';
    const vulns = Array.isArray(result.vulnerabilities) ? result.vulnerabilities : [];
    const confPct =
      typeof result.confidence_score === 'number'
        ? Math.max(0, Math.min(100, Math.round(result.confidence_score * 100)))
        : 0;
    const lineCount = Math.max(1, Math.min(200000, meta?.lineCount || trimmedCode.split('\n').length));
    const codePreview = clampString(meta?.preview || trimmedCode.trim() || 'Code snippet', 160, 'Code snippet');
    const docData = {
      ownerId: uid,
      language: clampString(result.language || 'Python', 64, 'Python'),
      riskLevel,
      vulnCount: Math.max(0, Math.min(10000, vulns.length)),
      confidencePct: confPct,
      provider: clampString(result.provider || 'AI Code Risk Analyzer Engine', 120, 'AI Code Risk Analyzer Engine'),
      codePreview,
      lineCount,
      code: trimmedCode,
      resultMap: buildResultMap(result),
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    };
    if (meta?.filePath) {
      docData.filePath = clampString(meta.filePath, 256);
    }

    await setDoc(doc(db, 'users', uid, 'scans', scanId), docData);
    return scanId;
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, `users/${currentUser?.uid}/scans`);
    return false;
  }
};

window.deleteCloudScanFromFirestore = async function deleteCloudScanFromFirestore(scanId) {
  if (!db || !currentUser || !currentUser.uid || !scanId) return;
  const path = `users/${currentUser.uid}/scans/${scanId}`;
  try {
    await deleteDoc(doc(db, 'users', currentUser.uid, 'scans', scanId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
};

window.getCloudScanById = function getCloudScanById(scanId) {
  return cloudScans.find((s) => s.id === scanId) || null;
};

window.getFirebaseCurrentUser = function getFirebaseCurrentUser() {
  return currentUser;
};

export function getFirebaseAnalytics() {
  return analytics;
}

initFirebaseClient();
