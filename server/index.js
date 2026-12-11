import express from 'express'
import fs from 'node:fs'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'

const here = p => fileURLToPath(new URL(p, import.meta.url))
const FILE = here('./db.json') // all admins, enquiries and edited content
const db = fs.existsSync(FILE) ? JSON.parse(fs.readFileSync(FILE)) : { admins: [], leads: [], content: {} }
const save = () => fs.writeFileSync(FILE, JSON.stringify(db, null, 2))
const hash = (pw, salt = crypto.randomBytes(16).toString('hex')) => `${salt}:${crypto.scryptSync(pw, salt, 64).toString('hex')}`
const check = (pw, h) => crypto.timingSafeEqual(Buffer.from(hash(pw, h.split(':')[0])), Buffer.from(h))
const text = (v, n = 3000) => String(v ?? '').slice(0, n)

if (!db.admins.length) {
  const pw = crypto.randomBytes(6).toString('hex')
  db.admins.push({ login: 'admin', name: 'Admin', photo: '', hash: hash(pw) })
  save()
  console.log(`\nFIRST LOGIN ->  login: admin   password: ${pw}\n`)
}

const app = express()
app.use(express.json({ limit: '1mb' }))
const sessions = new Map()
const hits = new Map()
const limit = (name, max) => (req, res, next) => {
  const k = name + req.ip, now = Date.now()
  const list = (hits.get(k) || []).filter(t => now - t < 600000)
  if (list.length >= max) return res.status(429).json({ error: 'Too many tries. Wait 10 minutes.' })
  hits.set(k, [...list, now]); next()
}
const sid = req => /sid=(\w+)/.exec(req.headers.cookie || '')?.[1]
const auth = (req, res, next) => {
  req.admin = db.admins.find(a => a.login === sessions.get(sid(req)))
  req.admin ? next() : res.status(401).json({ error: 'Please log in.' })
}
const pub = a => ({ login: a.login, name: a.name, photo: a.photo })
const bad = (res, error) => res.status(400).json({ error })

app.get('/api/content', (req, res) => res.json(db.content))
app.post('/api/leads', limit('lead', 10), (req, res) => {
  const { _subject, ...rest } = req.body
  const fields = Object.fromEntries(Object.entries(rest).slice(0, 10).map(([k, v]) => [text(k, 40), text(v)]))
  const type = /^Call/.test(_subject) ? 'Book a call' : /^Job/.test(_subject) ? 'Job application' : 'Get in touch'
  db.leads.unshift({ id: crypto.randomUUID(), type, date: new Date().toISOString(), done: false, fields })
  save(); res.json({ ok: true })
})
app.post('/api/login', limit('login', 10), (req, res) => {
  const a = db.admins.find(x => x.login === req.body.login)
  if (!a || !check(text(req.body.password, 200), a.hash)) return res.status(401).json({ error: 'Wrong login or password.' })
  const token = crypto.randomBytes(32).toString('hex')
  sessions.set(token, a.login)
  res.cookie('sid', token, { httpOnly: true, sameSite: 'strict', secure: req.secure }).json(pub(a))
})
app.post('/api/logout', (req, res) => { sessions.delete(sid(req)); res.clearCookie('sid').json({}) })

app.use('/api/admin', auth)
app.get('/api/admin/me', (req, res) => res.json(pub(req.admin)))
app.put('/api/admin/me', (req, res) => {
  const { photo, password, current } = req.body
  if (password) {
    if (!check(text(current, 200), req.admin.hash)) return bad(res, 'Current password is wrong.')
    if (password.length < 8) return bad(res, 'Password needs 8 or more characters.')
    req.admin.hash = hash(password)
  }
  if (photo?.startsWith('data:image/jpeg;base64,')) req.admin.photo = photo
  save(); res.json(pub(req.admin))
})
app.get('/api/admin/admins', (req, res) => res.json(db.admins.map(pub)))
app.post('/api/admin/admins', (req, res) => {
  const login = text(req.body.login, 60).trim(), password = text(req.body.password, 200)
  if (!login || password.length < 8) return bad(res, 'Enter a login and a password of 8+ characters.')
  if (db.admins.some(a => a.login === login)) return bad(res, 'This login already exists.')
  db.admins.push({ login, name: text(req.body.name, 60) || login, photo: String(req.body.photo).startsWith('data:image/jpeg;base64,') ? req.body.photo : '', hash: hash(password) })
  save(); res.json({})
})
app.delete('/api/admin/admins/:login', (req, res) => {
  if (req.params.login === req.admin.login) return bad(res, 'You cannot remove yourself.')
  db.admins = db.admins.filter(a => a.login !== req.params.login); save(); res.json({})
})
app.get('/api/admin/leads', (req, res) => res.json(db.leads))
app.patch('/api/admin/leads/:id', (req, res) => {
  const l = db.leads.find(x => x.id === req.params.id)
  if (l && 'done' in req.body) l.done = !!req.body.done
  if (l && 'note' in req.body) l.note = text(req.body.note)
  save(); res.json({})
})
app.delete('/api/admin/leads/:id', (req, res) => { db.leads = db.leads.filter(l => l.id !== req.params.id); save(); res.json({}) })
app.put('/api/admin/content/:key', (req, res) => {
  if (!/^[A-Z_]+$/.test(req.params.key) || req.body.value === undefined) return bad(res, 'Invalid content.')
  db.content[req.params.key] = req.body.value; save(); res.json({})
})

app.use(express.static(here('../dist')))
app.listen(process.env.PORT || 4000, () => console.log('Server running on http://localhost:4000'))
