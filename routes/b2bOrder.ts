/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''

      // Sanitization and RCE/sandbox escape validation
      const dataStr = typeof orderLinesData === 'string' ? orderLinesData : JSON.stringify(orderLinesData)

      const stripStrings = (code: string): string => {
        let sanitized = code.replace(/"(\\.|[^"\\])*"/g, '""')
        sanitized = sanitized.replace(/'(\\.|[^'\\])*'/g, "''")
        sanitized = sanitized.replace(/`(\\.|[^`\\])*`/g, '``')
        return sanitized
      }

      const hasForbiddenCharactersOrKeywords = (str: string): boolean => {
        if (str.includes('\\')) return true
        if (str.includes('`')) return true
        if (str.includes('+')) return true
        if (/\.[a-zA-Z_]/.test(str)) return true

        const criticalKeywords = [
          /constructor/i, /prototype/i, /__proto__/i, /process/i, /require/i,
          /child_process/i, /exec/i, /spawn/i, /fork/i, /global/i,
          /Function/i, /eval/i, /window/i, /document/i, /import/i,
          /Object/i, /Array/i, /String/i, /Buffer/i, /Reflect/i,
          /Proxy/i, /Symbol/i, /toString/i, /valueOf/i, /apply/i,
          /call/i, /concat/i, /join/i, /replace/i, /slice/i,
          /substr/i, /split/i, /match/i, /search/i, /reduce/i,
          /map/i, /assign/i, /create/i, /defineProperty/i, /defineProperties/i,
          /getPrototypeOf/i, /setPrototypeOf/i, /getOwnProperty/i, /entries/i,
          /keys/i, /values/i, /from/i, /of/i, /module/i,
          /exports/i, /console/i, /Promise/i, /Error/i, /setTimeout/i,
          /setInterval/i, /setImmediate/i
        ]

        for (const pattern of criticalKeywords) {
          if (pattern.test(str)) {
            return true
          }
        }

        const stripped = stripStrings(str)
        const contextKeywords = [
          /constructor/i, /prototype/i, /__proto__/i, /this/i, /arguments/i
        ]

        for (const pattern of contextKeywords) {
          if (pattern.test(stripped)) {
            return true
          }
        }

        return false
      }

      if (hasForbiddenCharactersOrKeywords(dataStr)) {
        res.status(400)
        next(new Error('Unsafe input detected'))
        return
      }

      try {
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
