const express = require('express');
const creds = require('../../db/userCredentials');
const ApiError = require('../../utils/ApiError');
const asyncHandler = require('../../utils/asyncHandler');
const { requireAuth, requireRole } = require('../../middleware/auth');

const router = express.Router();
const ROLES = ['Master', 'Admin', 'Staff'];
router.use(requireAuth, requireRole('Master', 'Admin'));

const validate = ({ email, password, role }, partial) => {
  if (!partial && (!email || !password)) throw ApiError.badRequest('email and password are required');
  if (email !== undefined && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email).trim())) throw ApiError.badRequest('a valid email is required');
  if (password !== undefined && String(password).length < 8) throw ApiError.badRequest('password must be at least 8 characters');
  if (role !== undefined && !ROLES.includes(role)) throw ApiError.badRequest(`role must be one of ${ROLES.join(', ')}`);
};
// Admins may only manage Staff credentials.
const guardRole = (req, role) => {
  if (req.user.role === 'Admin' && role && role !== 'Staff') throw ApiError.forbidden('Admins can only manage Staff');
};
const wrap = (fn) => asyncHandler(async (req, res) => {
  try { await fn(req, res); } catch (e) {
    if (/UNIQUE/.test(e.message || '')) throw ApiError.badRequest('email already exists');
    throw e;
  }
});

router.post('/', wrap((req, res) => {
  validate(req.body, false);
  guardRole(req, req.body.role || 'Staff');
  res.status(201).json({ success: true, data: creds.create({ ...req.body, email: req.body.email.trim().toLowerCase() }) });
}));
router.get('/', wrap((req, res) => res.json({ success: true, data: creds.list() })));
router.get('/:id', wrap((req, res) => {
  const u = creds.getById(Number(req.params.id));
  if (!u) throw ApiError.notFound('User not found');
  res.json({ success: true, data: u });
}));
router.patch('/:id', wrap((req, res) => {
  validate(req.body, true);
  const id = Number(req.params.id);
  const existing = creds.getById(id);
  if (!existing) throw ApiError.notFound('User not found');
  guardRole(req, existing.role);
  guardRole(req, req.body.role);
  res.json({ success: true, data: creds.update(id, { ...req.body, email: req.body.email?.trim().toLowerCase() }) });
}));
router.delete('/:id', wrap((req, res) => {
  const id = Number(req.params.id);
  const existing = creds.getById(id);
  if (!existing) throw ApiError.notFound('User not found');
  guardRole(req, existing.role);
  creds.remove(id);
  res.json({ success: true });
}));

module.exports = router;
