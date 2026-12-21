import { getQuery } from 'h3'
import { getShieldStore } from '../../utils/getStore'

export default defineEventHandler((event) => {
  const query = getQuery(event)
  const store = getShieldStore()
  const dates = store.listReportDates()
  const targetDate = String(query.date || dates[0] || '')

  if (!targetDate) {
    return { availableDates: [], report: null }
  }

  return {
    availableDates: dates,
    report: store.readDailyReports(targetDate)
  }
})
