package org.thoughtcrime.securesms.util

import java.text.FieldPosition
import java.text.SimpleDateFormat
import java.time.LocalDate
import java.util.Calendar
import java.util.Date
import java.util.GregorianCalendar
import java.util.Locale
import java.util.TimeZone

/** Display-only conversion. Stored timestamps and protocol dates are unchanged. */
internal object DisplayCalendar {
  private val breaks = intArrayOf(-61, 9, 38, 199, 426, 686, 756, 818, 1111, 1181, 1210, 1635, 2060, 2097, 2192, 2262, 2324, 2394, 2456, 3178)
  private val months = arrayOf("فروردین", "اردیبهشت", "خرداد", "تیر", "مرداد", "شهریور", "مهر", "آبان", "آذر", "دی", "بهمن", "اسفند")
  private val digits = "۰۱۲۳۴۵۶۷۸۹"

  data class PersianDate(val year: Int, val month: Int, val day: Int)

  private fun newYear(year: Int): LocalDate {
    require(year >= breaks.first() && year < breaks.last())
    val gy = year + 621
    var leaps = -14
    var previous = breaks.first()
    var jump = 0
    for (next in breaks.drop(1)) {
      jump = next - previous
      if (year < next) break
      leaps += jump / 33 * 8 + jump % 33 / 4
      previous = next
    }
    val offset = year - previous
    leaps += offset / 33 * 8 + (offset % 33 + 3) / 4
    if (jump % 33 == 4 && jump - offset == 4) leaps++
    val gregorianLeaps = gy / 4 - ((gy / 100 + 1) * 3) / 4 - 150
    return LocalDate.of(gy, 3, 20 + leaps - gregorianLeaps)
  }

  fun persianDate(date: LocalDate): PersianDate {
    var year = date.year - 621
    var start = newYear(year)
    if (date < start) {
      year--
      start = newYear(year)
    }
    val day = (date.toEpochDay() - start.toEpochDay()).toInt()
    return if (day < 186) PersianDate(year, day / 31 + 1, day % 31 + 1)
    else PersianDate(year, (day - 186) / 30 + 7, (day - 186) % 30 + 1)
  }

  private fun number(value: Int, width: Int): String =
    value.toString().padStart(width, '0').map { if (it in '0'..'9') digits[it - '0'] else it }.joinToString("")

  private fun persianPattern(pattern: String, date: PersianDate): String = buildString {
    var i = 0
    var quoted = false
    while (i < pattern.length) {
      val ch = pattern[i]
      if (ch == '\'') {
        append(ch)
        if (i + 1 < pattern.length && pattern[i + 1] == '\'') {
          append('\'')
          i += 2
          continue
        }
        quoted = !quoted
        i++
        continue
      }
      if (!quoted && ch in "yYMLdG") {
        var end = i + 1
        while (end < pattern.length && pattern[end] == ch) end++
        val width = end - i
        val value = when (ch) {
          'y', 'Y' -> if (width == 2) number(date.year % 100, 2) else number(date.year, width)
          'M', 'L' -> if (width >= 3) months[date.month - 1] else number(date.month, width)
          'd' -> number(date.day, width)
          else -> "هجری شمسی"
        }
        append('\'').append(value).append('\'')
        i = end
      } else {
        append(ch)
        i++
      }
    }
  }

  fun format(pattern: String, locale: Locale, date: Date, zone: TimeZone): String {
    val calendar = GregorianCalendar(zone, locale).apply { time = date }
    val day = LocalDate.of(calendar.get(Calendar.YEAR), calendar.get(Calendar.MONTH) + 1, calendar.get(Calendar.DAY_OF_MONTH))
    val displayPattern = if (locale.language == "fa" && day.year in 562..3798) {
      persianPattern(pattern, persianDate(day))
    } else pattern
    return SimpleDateFormat(displayPattern, locale).apply {
      this.calendar = calendar
      timeZone = zone
    }.format(date)
  }

  @JvmStatic
  fun formatter(pattern: String, locale: Locale): SimpleDateFormat =
    object : SimpleDateFormat(pattern, locale) {
      override fun format(date: Date, toAppendTo: StringBuffer, pos: FieldPosition): StringBuffer =
        toAppendTo.append(DisplayCalendar.format(toPattern(), locale, date, timeZone))
    }
}
