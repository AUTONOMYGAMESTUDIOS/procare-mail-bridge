const express = require('express');
const nodemailer = require('nodemailer');
const { ImapFlow } = require('imapflow');

const app = express();
app.use(express.json({ limit: '20mb' }));

const BRIDGE_SECRET = process.env.BRIDGE_SECRET;
const MAIL_PASSWORD = process.env.MAIL_PASSWORD;
const IMAP_HOST = 'mail.livemail.co.uk';
const SMTP_HOST = 'smtp.livemail.co.uk';

// Security check: only allow requests from your portal with your private secret
app.use((req, res, next) => {
  if (req.path === '/health') return next();
  const token = req.headers['x-bridge-token'];
  if (!BRIDGE_SECRET || token !== BRIDGE_SECRET) {
    return res.status(401).json({ error: 'Unauthorized bridge request' });
  }
  next();
});

app.get('/health', (req, res) => res.json({ status: 'ok' }));

// 1. Send Email / Invoice / Quote via SMTP
app.post('/send', async (req, res) => {
  try {
    const { from, to, cc, bcc, subject, html, text, attachments } = req.body;
    const transporter = nodemailer.createTransport({
      host: SMTP_HOST,
      port: 465,
      secure: true,
      auth: { user: from, pass: MAIL_PASSWORD },
    });

    const info = await transporter.sendMail({
      from,
      to,
      cc,
      bcc,
      subject,
      html,
      text,
      attachments: attachments?.map((a) => ({
        filename: a.filename,
        content: Buffer.from(a.base64, 'base64'),
        contentType: a.type,
      })),
    });

    res.json({ ok: true, messageId: info.messageId });
  } catch (err) {
    console.error('Send error:', err);
    res.status(500).json({ error: err.message || 'SMTP send failed' });
  }
});

// 2. Fetch Inbox / Folder Messages via IMAP
app.post('/list', async (req, res) => {
  const { user, folder = 'INBOX', limit = 20 } = req.body;
  const client = new ImapFlow({
    host: IMAP_HOST,
    port: 993,
    secure: true,
    auth: { user, pass: MAIL_PASSWORD },
    logger: false,
  });

  try {
    await client.connect();
    const lock = await client.getMailboxLock(folder);
    const messages = [];

    try {
      const mailbox = client.mailbox;
      const total = mailbox.exists || 0;
      if (total > 0) {
        const start = Math.max(1, total - limit + 1);
        for await (const msg of client.fetch(`${start}:*`, { envelope: true, flags: true, internalDate: true, uid: true })) {
          messages.push({
            uid: msg.uid,
            seq: msg.seq,
            date: msg.internalDate,
            subject: msg.envelope.subject || '(No subject)',
            from: msg.envelope.from?.[0]?.address || '',
            fromName: msg.envelope.from?.[0]?.name || '',
            to: msg.envelope.to?.[0]?.address || '',
            flags: Array.from(msg.flags || []),
          });
        }
      }
    } finally {
      lock.release();
    }
    await client.logout();
    res.json({ ok: true, messages: messages.reverse() });
  } catch (err) {
    console.error('IMAP list error:', err);
    try { await client.logout(); } catch (_) {}
    res.status(500).json({ error: err.message || 'IMAP list failed' });
  }
});

const PORT = process.env.PORT || 10000;
app.listen(PORT, () => console.log(`Mail bridge running on port ${PORT}`));
