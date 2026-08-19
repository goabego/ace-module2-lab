/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIp (ip: string): boolean {
  const normalized = ip.trim().toLowerCase()

  // IPv4 check
  const ipv4Pattern = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/
  const match = normalized.match(ipv4Pattern)
  if (match !== null) {
    const parts = match.slice(1).map(Number)
    if (parts.some(p => p < 0 || p > 255)) return true
    const [p0, p1, p2, p3] = parts

    // Loopback: 127.0.0.0/8
    if (p0 === 127) return true
    // Private RFC 1918:
    // 10.0.0.0/8
    if (p0 === 10) return true
    // 172.16.0.0/12
    if (p0 === 172 && p1 >= 16 && p1 <= 31) return true
    // 192.168.0.0/16
    if (p0 === 192 && p1 === 168) return true
    // Link-local: 169.254.0.0/16
    if (p0 === 169 && p1 === 254) return true
    // Unspecified / Broadcast: 0.0.0.0, 255.255.255.255
    if (p0 === 0 && p1 === 0 && p2 === 0 && p3 === 0) return true
    if (p0 === 255 && p1 === 255 && p2 === 255 && p3 === 255) return true

    return false
  }

  // IPv6 check
  // IPv6 Loopback: ::1
  if (normalized === '::1' || normalized === '0:0:0:0:0:0:0:1') return true
  // IPv6 Unspecified: ::
  if (normalized === '::' || normalized === '0:0:0:0:0:0:0:0') return true
  // IPv6 Link-local: fe80::/10
  if (normalized.startsWith('fe80:')) return true
  // IPv6 Unique Local Address: fc00::/7
  if (normalized.startsWith('fc') || normalized.startsWith('fd') || normalized.startsWith('fc:') || normalized.startsWith('fd:')) {
    const fcFdRegex = /^[fF][cdCD][0-9a-fA-F]{2}:/
    if (fcFdRegex.test(normalized) || normalized.startsWith('fc:') || normalized.startsWith('fd:')) {
      return true
    }
  }
  // IPv4-mapped IPv6 addresses: ::ffff:127.0.0.1
  if (normalized.startsWith('::ffff:')) {
    const ipv4Part = normalized.substring(7)
    return isPrivateIp(ipv4Part)
  }

  return false
}

async function isSafeUrl (urlString: string): Promise<boolean> {
  try {
    const parsedUrl = new URL(urlString)
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return false
    }
    let hostname = parsedUrl.hostname.toLowerCase()
    if (hostname.startsWith('[') && hostname.endsWith(']')) {
      hostname = hostname.substring(1, hostname.length - 1)
    }

    // Check if it's localhost or other local names
    if (hostname === 'localhost' || hostname.endsWith('.localhost') || hostname === 'localhost.localdomain') {
      return false
    }

    // Resolve DNS
    const addresses = await dns.promises.lookup(hostname, { all: true })
    for (const addr of addresses) {
      if (isPrivateIp(addr.address)) {
        return false
      }
    }
    return true
  } catch (err) {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        if (!await isSafeUrl(url)) {
          next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
          return
        }
        try {
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
