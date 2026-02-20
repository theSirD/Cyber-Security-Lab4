/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'

const QUARANTINE_DIR = path.resolve('ftp/quarantine')

export function serveQuarantineFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const file = params.file

    if (!file || file.includes('/') || file.includes('..')) {
      res.status(403)
      next(new Error('Invalid file name'))
      return
    }
    const resolvedPath = path.resolve(QUARANTINE_DIR, file)
    if (!resolvedPath.startsWith(QUARANTINE_DIR)) {
      res.status(403)
      next(new Error('Path traversal not allowed'))
      return
    }
    res.sendFile(resolvedPath, (err: Error | undefined) => {
      if (err) next(err)
    })
  }
}
