import express from "express";

/**
 * Enforces that authenticated requests belong to an administrator role.
 * When authentication is disabled on localhost, `req.user` is undefined and allowed through.
 */
export function requireAdmin(
  req: express.Request,
  res: express.Response,
  next: express.NextFunction
) {
  const user = (req as { user?: { role?: string } }).user;
  if (user && user.role !== "admin") {
    return res.status(403).json({ error: "Administrator access required" });
  }
  next();
}
