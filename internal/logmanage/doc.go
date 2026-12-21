// Package logmanage implements the bounded read-only and mutating lifecycle
// operations for pscku's user log directory: metadata-only status, strict
// ordered show, read-only purge preview, and confirmed purge execution.
//
// All operations are rooted at an already-resolved absolute logs directory
// string. The package imports only the standard library and internal/cache
// for the FSOps seam; it never loads configuration or durable state, never
// touches sibling paths, and never follows symlinks. Read-only operations and
// preview are zero-write; only confirmed real Purge unlinks validated planned
// log leaves and may create missing persistent lock sidecars.
package logmanage
