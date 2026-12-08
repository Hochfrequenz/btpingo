package btpingo_test

import (
	"testing"

	"github.com/corbym/gocrest/is"
	"github.com/corbym/gocrest/then"

	"github.com/hochfrequenz/btpingo"
	"github.com/hochfrequenz/btpingo/internal/testkit"
)

const sizeLimitDest = `{
	"destinationConfiguration":{"Name":"D","Type":"HTTP","URL":"http://placeholder","Authentication":"NoAuthentication","ProxyType":"OnPremise"}
}`

func Test_Service_OnPremResponseSizeLimit_DefaultWithoutOption(t *testing.T) {
	s := testkit.NewBTPStack(t, sizeLimitDest)
	svc, err := btpingo.NewService(s.Env)
	then.AssertThat(t, err, is.Nil())
	then.AssertThat(t, svc.OnPremResponseSizeLimit(), is.EqualTo(btpingo.DefaultOnPremResponseSizeLimit))
}

func Test_Service_OnPremResponseSizeLimit_ReflectsOption(t *testing.T) {
	s := testkit.NewBTPStack(t, sizeLimitDest)
	// Raised above the default: the case where a consumer's own cap,
	// pinned to the default, would silently become the lower one.
	const raised = 4 * btpingo.DefaultOnPremResponseSizeLimit
	svc, err := btpingo.NewService(s.Env, btpingo.WithOnPremResponseSizeLimit(raised))
	then.AssertThat(t, err, is.Nil())
	then.AssertThat(t, svc.OnPremResponseSizeLimit(), is.EqualTo(raised))

	lowered, err := btpingo.NewService(s.Env, btpingo.WithOnPremResponseSizeLimit(1024))
	then.AssertThat(t, err, is.Nil())
	then.AssertThat(t, lowered.OnPremResponseSizeLimit(), is.EqualTo(int64(1024)))
}

// Zero and negative reset to the default in NewService; the accessor
// reports that effective value, not the raw option argument.
func Test_Service_OnPremResponseSizeLimit_ReportsEffectiveValueAfterReset(t *testing.T) {
	s := testkit.NewBTPStack(t, sizeLimitDest)
	for _, raw := range []int64{0, -1} {
		svc, err := btpingo.NewService(s.Env, btpingo.WithOnPremResponseSizeLimit(raw))
		then.AssertThat(t, err, is.Nil())
		then.AssertThat(t, svc.OnPremResponseSizeLimit(), is.EqualTo(btpingo.DefaultOnPremResponseSizeLimit))
	}
}

// The last option wins, as for every other ServiceOption.
func Test_Service_OnPremResponseSizeLimit_LastOptionWins(t *testing.T) {
	s := testkit.NewBTPStack(t, sizeLimitDest)
	svc, err := btpingo.NewService(s.Env,
		btpingo.WithOnPremResponseSizeLimit(2048),
		btpingo.WithOnPremResponseSizeLimit(4096))
	then.AssertThat(t, err, is.Nil())
	then.AssertThat(t, svc.OnPremResponseSizeLimit(), is.EqualTo(int64(4096)))
}
