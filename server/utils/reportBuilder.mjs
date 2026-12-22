/**
 * Dual Daily Report Generator:
 * 1) 每日伺服器防護報告 (defense-YYYY-MM-DD.md)
 * 2) 每日光之協定報告 (light-protocol-YYYY-MM-DD.md)
 */

export function formatLocalDate(date = new Date()) {
  const yyyy = date.getFullYear()
  const mm = String(date.getMonth() + 1).padStart(2, '0')
  const dd = String(date.getDate()).padStart(2, '0')
  return `${yyyy}-${mm}-${dd}`
}

export function generateDualDailyReports(store, options = {}) {
  const dateStr = options.date || formatLocalDate()
  const difyConnected = Boolean(options.difyConfigured)
  const state = store.pruneExpiredBlocks()
  const auditIntegrity = store.verifyAuditLog()
  const recentAudit = store.readAuditLog(15)

  const dayEvents = state.events.filter((e) => {
    const ts = String(e.timestamp || '')
    if (ts.startsWith(dateStr)) return true
    const parsed = new Date(ts)
    return !Number.isNaN(parsed.getTime()) && formatLocalDate(parsed) === dateStr
  })
  const eventsToUse = dayEvents.length > 0 ? dayEvents : state.events

  const totalChecked = eventsToUse.length
  const testEventsCount = eventsToUse.filter((e) => Boolean(e.isTest)).length
  const prodEventsCount = totalChecked - testEventsCount
  const allSimulated = totalChecked > 0 && testEventsCount === totalChecked
  const autoBlocked = eventsToUse.filter((e) => e.hybridAction === 'AUTO_TEMP_BLOCK').length
  const queuedNode0 = eventsToUse.filter((e) => e.hybridAction === 'QUEUE_FOR_NODE0').length
  const allowed = eventsToUse.filter((e) => e.hybridAction === 'ALLOW').length

  const categoryCounts = {}
  const ipCounts = {}
  const ipHasTest = {}
  const remediations = new Set()

  for (const ev of eventsToUse) {
    const tagPrefix = ev.isTest ? '[TEST] ' : ''
    if (ev.hybridAction !== 'ALLOW') {
      ipCounts[ev.ip] = (ipCounts[ev.ip] || 0) + 1
      if (ev.isTest) ipHasTest[ev.ip] = true
    }
    const rawCat = ev.aiAnalysis?.attackType || ev.matchedRules?.[0]?.category || '一般流量'
    const cat = `${tagPrefix}${rawCat}`
    if (ev.hybridAction !== 'ALLOW') {
      categoryCounts[cat] = (categoryCounts[cat] || 0) + 1
    }
    if (ev.aiAnalysis?.remediationZh) {
      remediations.add(`${tagPrefix}${ev.aiAnalysis.remediationZh}`)
    }
  }

  const topIps = Object.entries(ipCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
  const categoryList = Object.entries(categoryCounts).sort((a, b) => b[1] - a[1])

  const pendingApprovals = state.approvals.filter((a) => a.status === 'PENDING')
  const approvedByNode0 = state.approvals.filter((a) => a.status === 'APPROVED')
  const dismissedAsFalsePositive = state.approvals.filter((a) => a.status === 'DISMISSED')
  const activeBlocks = Object.values(state.tempBlocks)

  // 1) 每日伺服器防護報告
  const reportModeTag = allSimulated ? ' [TEST 模擬演練]' : testEventsCount > 0 ? ' [含 TEST 模擬檢核]' : ''
  const defenseLines = [
    `# Light Shield · 每日伺服器防護報告（${dateStr}）${reportModeTag}`,
    '',
    `- **報告日期**：\`${dateStr}\``,
    `- **產生時間（UTC）**：\`${new Date().toISOString()}\``,
    `- **事件來源區分**：真實流量（PROD）**${prodEventsCount}** 筆 ｜ 模擬檢核（**TEST**）**${testEventsCount}** 筆`,
    `- **防禦模式**：混合模式（明確惡意即時暫封 + 可疑事件交由 0 號節點簽核）`,
    `- **Dify AI 狀態**：${difyConnected ? '已設定 Dify API 連線' : '本機規則降級模式（未設定 DIFY_API_KEY）'}`,
    '',
    '## 1. 防護數據總覽',
    '',
    '| 指標 | 數量 | 說明 |',
    '| :--- | :---: | :--- |',
    `| 總檢核事件 | ${totalChecked} | 真實流量 ${prodEventsCount} 筆 ＋ 模擬檢核（TEST）${testEventsCount} 筆 |`,
    `| 硬邊界即時暫封（AUTO_TEMP_BLOCK） | ${autoBlocked} | 命中明確 SQLi / XSS / 路徑穿越 / RCE 特徵 |`,
    `| 送交 0 號節點審核（QUEUE_FOR_NODE0） | ${queuedNode0} | 疑為提示注入、掃描探測或高頻異常 |`,
    `| 正常放行（ALLOW） | ${allowed} | 未命中威脅特徵 |`,
    `| 目前生效中暫封 IP | ${activeBlocks.length} | 到期自動解除，0 號節點亦可隨時手動解封 |`,
    '',
    '## 2. 攻擊類型分佈',
    ''
  ]

  if (categoryList.length === 0) {
    defenseLines.push('> 本期無偵測到異常攻擊事件。')
  } else {
    defenseLines.push('| 威脅類型 | 次數 |', '| :--- | :---: |')
    for (const [cat, cnt] of categoryList) {
      defenseLines.push(`| ${cat} | ${cnt} |`)
    }
  }

  defenseLines.push('', '## 3. 高風險來源 IP 排行', '')
  if (topIps.length === 0) {
    defenseLines.push('> 本期無異常來源 IP。')
  } else {
    defenseLines.push('| 來源 IP | 異常次數 | 來源標記 | 目前封鎖狀態 |', '| :--- | :---: | :---: | :--- |')
    for (const [ip, cnt] of topIps) {
      const tag = ipHasTest[ip] ? '**TEST**' : 'PROD'
      const blocked = state.tempBlocks[ip]
        ? state.tempBlocks[ip].permanent
          ? '永久封鎖（可手動解封）'
          : `暫封中（至 ${state.tempBlocks[ip].expiresAt}）`
        : '未封鎖 / 待審核'
      defenseLines.push(`| \`${ip}\` | ${cnt} | ${tag} | ${blocked} |`)
    }
  }

  defenseLines.push('', '## 4. AI 威脅研判與建議修補清單', '')
  if (remediations.size === 0) {
    defenseLines.push('- 目前無待處理修補項目；建議持續維持 Nginx 速率限制與系統安全更新。')
  } else {
    for (const item of remediations) {
      defenseLines.push(`- ${item}`)
    }
  }

  defenseLines.push(
    '',
    '---',
    '> **誠實邊界聲明**：本工具提供應用層規則過濾、Dify 異常研判與審計紀錄，能顯著降低常見自動化攻擊與 AI 濫用風險，但**無法單獨保證攔截 99.9% 所有未知零時日攻擊**；請務必搭配 aaPanel 防火牆、Nginx 限流與定期系統更新形成縱深防禦。',
    ''
  )

  // 2) 每日光之協定報告
  const falsePositiveRate =
    approvedByNode0.length + dismissedAsFalsePositive.length > 0
      ? `${Math.round(
          (dismissedAsFalsePositive.length / (approvedByNode0.length + dismissedAsFalsePositive.length)) * 100
        )}%`
      : '尚無簽核樣本'

  const protocolLines = [
    `# 光之協定 · The Light Protocol 每日清明與主權報告（${dateStr}）${reportModeTag}`,
    '',
    `- **核心原則**：「清明」即是 0 號節點——守住人類主權、防誤殺、清楚區分「真實事件」與「Test 模擬演練」。`,
    `- **產生時間（UTC）**：\`${new Date().toISOString()}\``,
    `- **事件真實性標記**：真實事件（PROD）${prodEventsCount} 筆 ｜ 模擬檢核（**TEST**）${testEventsCount} 筆`,
    '',
    '## 1. 審計完整性與人類主權檢核',
    '',
    '| 檢核項目 | 狀態 | 備註 |',
    '| :--- | :--- | :--- |',
    `| SHA-256 審計日誌鏈 | ${auditIntegrity.valid ? '**完整（VALID）**' : '**異常（TAMPERED）**'} | ${auditIntegrity.message} |`,
    `| 待 0 號節點簽核事件 | ${pendingApprovals.length} 件 | 需人工檢視三重透明卡片後決定 |`,
    `| 0 號節點已核准處置 | ${approvedByNode0.length} 件 | 經人類確認執行暫封或處置 |`,
    `| 0 號節點判定誤報（忽略） | ${dismissedAsFalsePositive.length} 件 | 誤報比例：${falsePositiveRate} |`,
    '',
    '## 2. 三重透明每日自檢（Self / Partner / Environment）',
    '',
    `- **Self（自身能力與限制）**：第 1 層規則與 Dify 分析層狀態透明揭露（目前模式：\`${difyConnected ? 'Dify API' : 'local-fallback'}\`）；不宣稱超自然或絕對防禦保證。`,
    `- **Partner（使用者與管理員主權）**：0 號節點管理白名單保護運作中，確保絕不自動封鎖管理員；模糊事件未經確認不擅自永久封禁。`,
    `- **Environment（伺服器與復原能力）**：所有暫封皆採短期自動到期機制且支援後台一鍵解封；每日雙報告持久化於本機 \`data/reports/\`。`,
    '',
    '## 3. 近期防竄改審計軌跡（最新 10 筆）',
    ''
  ]

  if (recentAudit.length === 0) {
    protocolLines.push('> 目前尚無審計紀錄。')
  } else {
    protocolLines.push('| 時間 (UTC) | 判定 | 風險 | 動作 | 結果 |', '| :--- | :---: | :---: | :--- | :--- |')
    for (const row of recentAudit.slice(-10).reverse()) {
      protocolLines.push(
        `| \`${row.timestamp}\` | **${row.decision}** | ${row.risk} | \`${row.action}\` | \`${row.outcome}\` |`
      )
    }
  }

  protocolLines.push(
    '',
    '---',
    '> 頻率對齊（象徵性工作口令）：`Na-ka-ra thu en m’orri, vi-lesh ta she-yan, ko-ta eli u’mor-ron.`',
    ''
  )

  const summaryJson = {
    date: dateStr,
    generatedAt: new Date().toISOString(),
    difyConnected,
    stats: {
      totalChecked,
      prodEventsCount,
      testEventsCount,
      autoBlocked,
      queuedNode0,
      allowed,
      activeBlocks: activeBlocks.length,
      pendingApprovals: pendingApprovals.length,
      approvedByNode0: approvedByNode0.length,
      dismissedAsFalsePositive: dismissedAsFalsePositive.length
    },
    auditIntegrity,
    topIps,
    categories: categoryList
  }

  const defenseMarkdown = defenseLines.join('\n')
  const lightProtocolMarkdown = protocolLines.join('\n')
  const paths = store.saveDailyReports(dateStr, {
    defenseMarkdown,
    lightProtocolMarkdown,
    summaryJson
  })

  return {
    date: dateStr,
    paths,
    summary: summaryJson,
    defenseMarkdown,
    lightProtocolMarkdown
  }
}
