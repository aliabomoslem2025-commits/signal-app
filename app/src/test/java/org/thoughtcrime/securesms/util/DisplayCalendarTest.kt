package org.thoughtcrime.securesms.util

import org.junit.Assert.assertEquals
import org.junit.Test
import java.time.LocalDate
import java.time.Instant
import java.util.Date
import java.util.Locale
import java.util.TimeZone

class DisplayCalendarTest {
  @Test fun nowruzAndLeapDay() {
    assertEquals(DisplayCalendar.PersianDate(1403, 1, 1), DisplayCalendar.persianDate(LocalDate.of(2024, 3, 20)))
    assertEquals(DisplayCalendar.PersianDate(1403, 12, 30), DisplayCalendar.persianDate(LocalDate.of(2025, 3, 20)))
    assertEquals(DisplayCalendar.PersianDate(1404, 1, 1), DisplayCalendar.persianDate(LocalDate.of(2025, 3, 21)))
    assertEquals(DisplayCalendar.PersianDate(1405, 9, 25), DisplayCalendar.persianDate(LocalDate.of(2026, 12, 16)))
  }

  @Test fun calendarFollowsLanguage() {
    val zone = TimeZone.getTimeZone("UTC")
    val date = Date(Instant.parse("2025-03-21T00:00:00Z").toEpochMilli())
    assertEquals("۱۴۰۴/۰۱/۰۱", DisplayCalendar.format("yyyy/MM/dd", Locale.forLanguageTag("fa-IR"), date, zone))
    assertEquals("2025/03/21", DisplayCalendar.format("yyyy/MM/dd", Locale.US, date, zone))
  }

  @Test fun localMidnightUsesSelectedTimeZone() {
    val date = Date(Instant.parse("2025-03-20T21:00:00Z").toEpochMilli())
    assertEquals("۱۴۰۴/۰۱/۰۱", DisplayCalendar.format("yyyy/MM/dd", Locale.forLanguageTag("fa-IR"), date, TimeZone.getTimeZone("Asia/Tehran")))
  }
}
