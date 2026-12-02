package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
)

func clockInAppWithRole(role string) *fiber.App {
	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		c.Locals("tenant_id", "default")
		c.Locals("user_role", role)
		c.Locals("user_id", "test-user")
		return c.Next()
	})
	app.Post("/api/attendance/clock-in", clockIn)
	return app
}

func postClockIn(t *testing.T, role, localDate string) (int, map[string]interface{}) {
	t.Helper()
	body := fmt.Sprintf(`{"employeeId":"emp-1","localDate":%q}`, localDate)
	req := httptest.NewRequest("POST", "/api/attendance/clock-in", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := clockInAppWithRole(role).Test(req)
	if err != nil {
		t.Fatalf("app test failed: %v", err)
	}
	var result map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&result)
	return resp.StatusCode, result
}

func TestValidateClockInLocalDate(t *testing.T) {
	now := time.Date(2026, 5, 4, 10, 30, 0, 0, time.UTC)
	today := now.Format("2006-01-02")

	cases := []struct {
		name string
		date string
		role string
		ok   bool
	}{
		{"today", today, "employee", true},
		{"yesterday", "2026-05-03", "employee", true},
		{"one day ahead", "2026-05-05", "employee", true},
		{"two days ahead", "2026-05-06", "employee", false},
		{"inside backfill window", "2026-04-27", "employee", true},
		{"beyond backfill window", "2026-04-04", "employee", false},
		{"beyond window for admin", "2026-04-04", "admin", true},
		{"beyond window for hr", "2026-04-04", "hr", true},
		{"impossible calendar date", "2026-02-30", "admin", false},
		{"malformed", "04/05/2026", "employee", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := validateClockInLocalDate(tc.date, tc.role, now)
			if tc.ok && msg != "" {
				t.Errorf("expected %q to be accepted, got %q", tc.date, msg)
			}
			if !tc.ok && msg == "" {
				t.Errorf("expected %q to be rejected", tc.date)
			}
		})
	}
}

func TestValidateClockInLocalDateHonoursBackfillEnv(t *testing.T) {
	now := time.Date(2026, 5, 4, 10, 30, 0, 0, time.UTC)
	t.Setenv("ATTENDANCE_BACKFILL_DAYS", "30")

	if msg := validateClockInLocalDate("2026-04-10", "employee", now); msg != "" {
		t.Errorf("expected a 30-day backfill window to accept the date, got %q", msg)
	}
}

func TestClockInRejectsImpossibleDateWithCode(t *testing.T) {
	future := time.Now().UTC().AddDate(0, 0, 5).Format("2006-01-02")
	code, result := postClockIn(t, "employee", future)
	if code != 400 {
		t.Fatalf("expected 400 for a date beyond the grace period, got %d", code)
	}
	if result["code"] != "INVALID_LOCAL_DATE" {
		t.Errorf("expected INVALID_LOCAL_DATE code, got %v", result["code"])
	}
}

func TestClockInRejectsBackfillBeyondWindow(t *testing.T) {
	old := time.Now().UTC().AddDate(0, 0, -30).Format("2006-01-02")
	code, result := postClockIn(t, "employee", old)
	if code != 400 {
		t.Fatalf("expected 400 for a backfill outside the window, got %d", code)
	}
	if result["code"] != "INVALID_LOCAL_DATE" {
		t.Errorf("expected INVALID_LOCAL_DATE code, got %v", result["code"])
	}
}

func TestClockInAllowsAdminBackfill(t *testing.T) {
	old := time.Now().UTC().AddDate(0, 0, -30).Format("2006-01-02")
	code, _ := postClockIn(t, "admin", old)
	if code != 200 {
		t.Errorf("expected an admin backfill to be accepted, got %d", code)
	}
}

func TestClockInRejectsInvalidCalendarDate(t *testing.T) {
	code, result := postClockIn(t, "employee", "2026-02-30")
	if code != 400 {
		t.Fatalf("expected 400 for an impossible calendar date, got %d", code)
	}
	if result["code"] != "INVALID_LOCAL_DATE" {
		t.Errorf("expected INVALID_LOCAL_DATE code, got %v", result["code"])
	}
}
