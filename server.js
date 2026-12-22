const path = require('path');
const express = require('express');
const admin = require('firebase-admin');

const app = express();
app.use(express.json({ limit: '15mb' }));

if (!admin.apps.length) {
  let serviceAccount = null;
  if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
    serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON);
  }

  admin.initializeApp({
    ...(serviceAccount ? { credential: admin.credential.cert(serviceAccount) } : {}),
    databaseURL:
      process.env.FIREBASE_DATABASE_URL ||
      'https://edu-project-6272d-default-rtdb.firebaseio.com'
  });
}

const db = admin.database();

// Talaba paneli va statik fayllar (index.html o'zgarmaydi)
app.use(express.static(path.join(__dirname, 'public'), { index: 'index.html' }));

// Server-tomonida Admin ID Token va ruxsat tekshiruvi
async function requireAdmin(req, res, next) {
  try {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    if (!token) {
      return res.status(401).json({ ok: false, error: 'Authorization Bearer token talab qilinadi' });
    }

    const decoded = await admin.auth().verifyIdToken(token);
    const uid = decoded.uid;

    const snap = await db.ref('settings/admin_uids').get();
    const rawUids = snap.val();
    const allowList = Array.isArray(rawUids)
      ? rawUids.map(String)
      : rawUids && typeof rawUids === 'object'
      ? Object.values(rawUids).map(String)
      : [];

    const isClaimAdmin = decoded.admin === true || decoded.role === 'admin';
    const isDbAdmin = allowList.includes(uid);

    if (!isClaimAdmin && !isDbAdmin) {
      return res.status(403).json({ ok: false, error: 'Admin huquqi tasdiqlanmadi' });
    }

    req.adminUser = { uid, email: decoded.email || '' };
    return next();
  } catch (err) {
    return res.status(401).json({ ok: false, error: 'Token yaroqsiz yoki muddati tugagan' });
  }
}

// Sessiyani tekshirish
app.get('/api/admin/me', requireAdmin, (req, res) => {
  res.json({ ok: true, admin: req.adminUser });
});

// To'lovni tasdiqlash / rad etish (audit log bilan)
app.post('/api/admin/payments/:id/decision', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { decision } = req.body || {};
    if (!['approved', 'rejected'].includes(decision)) {
      return res.status(400).json({ ok: false, error: 'Noto‘g‘ri qaror' });
    }

    const ref = db.ref(`purchases/${id}`);
    const snap = await ref.get();
    if (!snap.exists()) {
      return res.status(404).json({ ok: false, error: 'To‘lov topilmadi' });
    }

    const purchase = snap.val();
    const days = Number(purchase.premiumDays || 30);
    const now = Date.now();
    const patch = {
      status: decision,
      reviewedBy: req.adminUser.uid,
      reviewedAt: now
    };
    if (decision === 'approved') {
      patch.approvedAt = now;
      if (purchase.isAiPremium) {
        patch.expiresAt = now + days * 864e5;
      }
    }

    await ref.update(patch);
    await db.ref('audit_logs').push({
      action: `payment_${decision}`,
      targetId: id,
      adminUid: req.adminUser.uid,
      adminEmail: req.adminUser.email,
      createdAt: now
    });

    return res.json({ ok: true, status: decision });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'Server xatosi' });
  }
});

// Talaba profilini tahrirlash / bloklash (server-tomoni)
app.patch('/api/admin/students/:uid', requireAdmin, async (req, res) => {
  try {
    const { uid } = req.params;
    const { name, username, email, contact, course, blocked } = req.body || {};
    const patch = { updatedAt: Date.now() };
    if (name !== undefined) patch.name = String(name).trim();
    if (username !== undefined) patch.username = String(username).trim();
    if (email !== undefined) patch.email = String(email).trim();
    if (contact !== undefined) patch.contact = String(contact).trim();
    if (course !== undefined) patch.course = String(course).trim();
    if (blocked !== undefined) patch.blocked = Boolean(blocked);

    await db.ref(`profiles/${uid}`).update(patch);
    await db.ref('audit_logs').push({
      action: 'student_update',
      targetId: uid,
      adminUid: req.adminUser.uid,
      createdAt: Date.now()
    });
    return res.json({ ok: true });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'Server xatosi' });
  }
});

// Admin yo'llari
const ADMIN_ROUTES = [
  '/admin',
  '/admin/',
  '/admin/dashboard',
  '/admin/projects',
  '/admin/students',
  '/admin/orders',
  '/admin/payments',
  '/admin/support',
  '/admin/forum',
  '/admin/ai',
  '/admin/settings'
];

app.get(ADMIN_ROUTES, (req, res) => {
  res.sendFile(path.join(__dirname, 'public/admin/index.html'));
});

const PORT = Number(process.env.PORT || 3000);
app.listen(PORT, () => {
  console.log(`EDUProjects PRO server running on http://localhost:${PORT}`);
});
