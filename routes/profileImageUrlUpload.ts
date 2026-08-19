/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import { URL } from 'node:url'
import dns from 'node:dns/promises'
import net from 'node:net'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIp (ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number)
    if (parts.length !== 4 || parts.some(isNaN)) return true

    // 127.0.0.0/8
    if (parts[0] === 127) return true
    // 10.0.0.0/8
    if (parts[0] === 10) return true
    // 172.16.0.0/12
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true
    // 192.168.0.0/16
    if (parts[0] === 192 && parts[1] === 168) return true
    // 169.254.0.0/16
    if (parts[0] === 169 && parts[1] === 254) return true
    // 0.0.0.0
    if (ip === '0.0.0.0') return true

    return false
  } else if (net.isIPv6(ip)) {
    const lowerIp = ip.toLowerCase()
    if (lowerIp === '::1' || lowerIp === '::') return true
    if (lowerIp.startsWith('::ffff:')) {
      const mappedIp = ip.substring(7)
      if (net.isIPv4(mappedIp)) {
        return isPrivateIp(mappedIp)
      }
    }
    if (lowerIp.startsWith('fe8') || lowerIp.startsWith('fe9') || lowerIp.startsWith('fea') || lowerIp.startsWith('feb')) return true
    if (lowerIp.startsWith('fc') || lowerIp.startsWith('fd')) return true
    return false
  }
  return true
}

async function validateUrl (urlString: string): Promise<void> {
  let parsedUrl: URL
  try {
    parsedUrl = new URL(urlString)
  } catch (err) {
    throw new Error('Invalid URL')
  }

  if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
    throw new Error('Only HTTP and HTTPS protocols are allowed')
  }

  let hostname = parsedUrl.hostname.toLowerCase()
  if (hostname.endsWith('.')) {
    hostname = hostname.slice(0, -1)
  }

  if (hostname === 'localhost') {
    throw new Error('Access to localhost is not allowed')
  }

  if (net.isIP(hostname) !== 0) {
    if (isPrivateIp(hostname)) {
      throw new Error('Access to private/local IP addresses is not allowed')
    }
  } else {
    try {
      const lookupResult = await dns.lookup(hostname, { all: true })
      for (const res of lookupResult) {
        if (isPrivateIp(res.address)) {
          throw new Error('Access to private/local IP addresses is not allowed')
        }
      }
    } catch (err) {
      throw new Error('Could not resolve hostname')
    }
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          await validateUrl(url)
        } catch (error: any) {
          next(new Error('Blocked illegal activity: ' + error.message))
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
