package scripts

import (
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// one document of a manifest file
type manifest struct {
	kind, name, text string
}

var (
	docSplit    = regexp.MustCompile(`(?m)^---\s*$`)
	kindLine    = regexp.MustCompile(`(?m)^kind:\s*(\S+)\s*$`)
	nameLine    = regexp.MustCompile(`(?m)^  name:\s*(\S+)\s*$`)
	argsLine    = regexp.MustCompile(`(?m)^\s+args:[ \t]*`)
	argItem     = regexp.MustCompile(`^\s+- (.*)$`)
	recreate    = regexp.MustCompile(`strategy:\s*(\{\s*type:\s*Recreate\s*\}|\n\s+type:\s*Recreate\b)`)
	oneDot      = regexp.MustCompile(`(?m)^      dnsConfig: \{options: \[\{name: ndots, value: "1"\}\]\}$`)
	pullNever   = regexp.MustCompile(`image: jimichi/(?:relay|client):dev\s+imagePullPolicy: Never\s`)
	flowItem    = regexp.MustCompile(`"([^"]*)"`)
	dropAll     = regexp.MustCompile(`drop:\s*\[\s*"?ALL"?\s*\]`)
	mailboxFlag = regexp.MustCompile(`(?m)^MAILBOX_RELAY="\$\{MAILBOX_RELAY:-(\S+)\}"$`)
)

func manifests(t *testing.T, name string) map[string]manifest {
	t.Helper()
	return manifestsIn(t, "base", name)
}

func manifestsIn(t *testing.T, dir, name string) map[string]manifest {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "deploy", dir, name))
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]manifest)
	for _, doc := range docSplit.Split(string(raw), -1) {
		kind, named := kindLine.FindStringSubmatch(doc), nameLine.FindStringSubmatch(doc)
		if kind == nil || named == nil {
			continue
		}
		out[kind[1]+"/"+named[1]] = manifest{kind: kind[1], name: named[1], text: doc}
	}
	return out
}

// the arguments of the one container, in the flow form ["-a", "b"] or as a
// block list of quoted items
func argsOf(t *testing.T, m manifest) []string {
	t.Helper()
	loc := argsLine.FindStringIndex(m.text)
	if loc == nil {
		t.Fatalf("%s: no args", m.name)
	}
	rest := m.text[loc[1]:]
	var args []string
	if strings.HasPrefix(rest, "[") {
		end := strings.Index(rest, "]")
		for _, item := range flowItem.FindAllStringSubmatch(rest[1:end], -1) {
			args = append(args, item[1])
		}
		return args
	}
	for _, line := range strings.Split(rest, "\n")[1:] {
		item := argItem.FindStringSubmatch(line)
		if item == nil {
			break
		}
		args = append(args, strings.Trim(item[1], `"`))
	}
	return args
}

// the value after a flag, or "" when the flag is absent
func flagValue(args []string, flag string) string {
	i := slices.Index(args, flag)
	if i < 0 || i+1 >= len(args) {
		return ""
	}
	return args[i+1]
}

// what every pod of the testbed keeps: a new pod for every rollout, no
// capability at all, a read-only root, no volume to write a key to, an image
// that only the operator loads and names asked as they are written
func hardened(t *testing.T, m manifest) {
	t.Helper()
	confined(t, m, append(confinement(m), want{"no volume", !strings.Contains(m.text, "volumes:") && !strings.Contains(m.text, "volumeMounts:")}))
}

type want struct {
	what string
	ok   bool
}

// what hardened asks of a pod besides having no volume
func confinement(m manifest) []want {
	return []want{
		{"strategy Recreate", recreate.MatchString(m.text)},
		{"no capability added: IPC_LOCK does nothing for a user other than root", !strings.Contains(m.text, "add:") && !strings.Contains(m.text, "IPC_LOCK")},
		{"every capability dropped", dropAll.MatchString(m.text)},
		{"an image the node never pulls", strings.Count(m.text, "image: ") == 1 && pullNever.MatchString(m.text)},
		{"a full name resolved before any search domain (ndots:1)", oneDot.MatchString(m.text)},
		{"a read-only root", strings.Contains(m.text, "readOnlyRootFilesystem: true")},
		{"no privilege escalation", strings.Contains(m.text, "allowPrivilegeEscalation: false")},
		{"a user other than root", strings.Contains(m.text, "runAsNonRoot: true")},
		{"no NET_ADMIN", !strings.Contains(m.text, "NET_ADMIN")},
	}
}

func confined(t *testing.T, m manifest, wants []want) {
	t.Helper()
	for _, c := range wants {
		if !c.ok {
			t.Errorf("%s: want %s", m.name, c.what)
		}
	}
}

// the client with a foreign anchor runs outside the manifests and is set up as
// the clients of the stand are
func TestDeploymentHandsTheLinkKEMOver(t *testing.T) {
	b, err := os.ReadFile(script(t, "e2e.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`--from-literal=suite="$SUITE" --from-literal=link_kem="$LINK_KEM"`, `"-suite", "$SUITE", "-link-kem", "$LINK_KEM", "-keymem", "all,lockall", "-ca", "$foreign"`} {
		if strings.Count(string(b), want) != 1 {
			t.Errorf("e2e.sh: want %s once", want)
		}
	}
	mk, err := os.ReadFile(filepath.Join("..", "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mk), "\nLINK_KEM ?= suite\n") || !regexp.MustCompile(`(?m)^export .*\bLINK_KEM\b`).Match(mk) {
		t.Error("the Makefile does not hand LINK_KEM over with the default suite")
	}
}

// a relay or a client built without the experiment refuses -keymem all, so an
// image line that lost it would show only once the pods fail to start: two
// lines in each of the Makefile and redeploy.sh, four in the CI. A plain docker
// build has it by default, so the lab, which is built without, has to say so
func TestImagesAreBuiltWithTheSecretExperiment(t *testing.T) {
	for path, want := range map[string]int{
		filepath.Join("..", "Makefile"):                       2,
		script(t, "redeploy.sh"):                              2,
		filepath.Join("..", ".github", "workflows", "ci.yml"): 4,
	} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines := regexp.MustCompile(`(?m)^.*docker build .*TARGET=(relay|client)\b.*$`).FindAllString(string(b), -1)
		if len(lines) != want {
			t.Errorf("%s: %d builds of a relay or a client, want %d", path, len(lines), want)
		}
		for _, line := range lines {
			if !strings.Contains(line, " --build-arg GOEXPERIMENT=runtimesecret ") {
				t.Errorf("%s: %s", path, strings.TrimSpace(line))
			}
		}
	}
	for path, want := range map[string]string{
		filepath.Join("..", "Dockerfile"):                     `(?m)^ARG GOEXPERIMENT=runtimesecret$`,
		script(t, "sweep.sh"):                                 `(?m)^docker build .*TARGET=lab --build-arg GOEXPERIMENT= -t `,
		filepath.Join("..", ".github", "workflows", "ci.yml"): `(?m)^ *docker build .*TARGET=lab --build-arg GOEXPERIMENT= -t `,
	} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(regexp.MustCompile(want).FindAllString(string(b), -1)); n != 1 {
			t.Errorf("%s: %d lines match %s, want 1", path, n, want)
		}
	}
}

func explicitFlags(t *testing.T, m manifest) {
	t.Helper()
	if got := flagValue(argsOf(t, m), "-keymem"); got != "all,lockall" {
		t.Errorf("%s: -keymem %q, want all,lockall", m.name, got)
	}
	if got := flagValue(argsOf(t, m), "-suite"); got != "$(JIMICHI_SUITE)" {
		t.Errorf("%s: -suite %q, want ConfigMap environment reference", m.name, got)
	}
	if !regexp.MustCompile(`name: JIMICHI_SUITE\s+valueFrom:\s+configMapKeyRef: \{name: jimichi-config, key: suite\}`).MatchString(m.text) {
		t.Errorf("%s: no jimichi-config/suite environment source", m.name)
	}
	if got := flagValue(argsOf(t, m), "-link-kem"); got != "$(JIMICHI_LINK_KEM)" {
		t.Errorf("%s: -link-kem %q, want ConfigMap environment reference", m.name, got)
	}
	if !regexp.MustCompile(`name: JIMICHI_LINK_KEM\s+valueFrom:\s+configMapKeyRef: \{name: jimichi-config, key: link_kem\}`).MatchString(m.text) {
		t.Errorf("%s: no jimichi-config/link_kem environment source", m.name)
	}
}

// the two clients of the conversation: each its own deployment, selected by
// its own label besides app=client, which the network policy admits to the
// cell ports, with no port of its own and the mailbox the e2e checks read
func TestClientManifestsKeepTheConversation(t *testing.T) {
	all := manifests(t, "client.yaml")
	checks, err := os.ReadFile(script(t, "checks.sh"))
	if err != nil {
		t.Fatal(err)
	}
	relay := mailboxFlag.FindSubmatch(checks)
	if relay == nil {
		t.Fatal("checks.sh names no default MAILBOX_RELAY")
	}
	mailbox := string(relay[1]) + ".jimichi.svc.cluster.local:9000"
	for _, c := range []struct {
		name  string
		label string
		args  map[string]string
		flags []string
	}{
		{"client-a", "a", map[string]string{"-count": "0", "-interval": "2s"}, nil},
		{"client-b", "b", map[string]string{"-interval": "0"}, []string{"-respond"}},
	} {
		m, ok := all["Deployment/"+c.name]
		if !ok {
			t.Fatalf("no deployment %s", c.name)
		}
		hardened(t, m)
		explicitFlags(t, m)
		labels := "{app: client, client: " + c.label + "}"
		if strings.Count(m.text, labels) != 3 || !strings.Contains(m.text, "matchLabels: "+labels) {
			t.Errorf("%s: want the labels and the selector %s", c.name, labels)
		}
		if strings.Contains(m.text, "ports:") {
			t.Errorf("%s: the admin port is reached only through a port-forward, want no ports", c.name)
		}
		args := argsOf(t, m)
		for flag, want := range map[string]string{
			"-ca": "$(JIMICHI_CA)", "-hops": "3", "-rate": "200ms", "-mailbox": mailbox,
		} {
			if got := flagValue(args, flag); got != want {
				t.Errorf("%s: %s %q, want %q", c.name, flag, got, want)
			}
		}
		for flag, want := range c.args {
			if got := flagValue(args, flag); got != want {
				t.Errorf("%s: %s %q, want %q", c.name, flag, got, want)
			}
		}
		for _, flag := range c.flags {
			if !slices.Contains(args, flag) {
				t.Errorf("%s: no %s in %q", c.name, flag, args)
			}
		}
		if nodes := strings.Split(flagValue(args, "-nodes"), ","); len(nodes) != 5 || nodes[4] != mailbox {
			t.Errorf("%s: -nodes %q, want five relays ending on the mailbox", c.name, nodes)
		}
	}
}

// every file that can start a pod or a container of the stand
func standFiles(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, root := range []string{"deploy", "scripts", "Makefile", filepath.Join(".github", "workflows")} {
		err := filepath.WalkDir(filepath.Join("..", root), func(file string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(file, ".go") {
				return err
			}
			raw, err := os.ReadFile(file)
			out[filepath.ToSlash(file)] = strings.ReplaceAll(string(raw), "\r\n", "\n")
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// the arguments of every container of the client image, in the manifests and in
// the pods the scripts start by hand
func clientRuns(t *testing.T, files map[string]string) map[string][]string {
	t.Helper()
	image := regexp.MustCompile(`(?m)^\s*(?:- )?"?image"?: "?jimichi/client:dev"?,?[ \t]*$`)
	args := regexp.MustCompile(`(?m)^\s+"?args"?:[ \t]*`)
	out := map[string][]string{}
	for file, text := range files {
		for _, at := range image.FindAllStringIndex(text, -1) {
			name := file + ":" + strconv.Itoa(1+strings.Count(text[:at[1]], "\n"))
			loc := args.FindStringIndex(text[at[1]:])
			if loc == nil {
				t.Fatalf("%s: a client with no args", name)
			}
			out[name] = argsOf(t, manifest{name: name, text: "\n  args: " + text[at[1]+loc[1]:]})
		}
	}
	return out
}

// the lines that may name the client image: the image field whose arguments
// clientRuns reads, a build, a load, an inspect, and the pod of a foreign
// anchor, whose overrides hold such a field. No other command fits on the line
var clientMentions = []*regexp.Regexp{
	regexp.MustCompile(`^(?:- )?"?image"?: "?jimichi/client:dev"?,?$`),
	regexp.MustCompile(`^docker build [^;&|]*-t jimichi/client:dev \.(?: >/dev/null)?$`),
	regexp.MustCompile(`^kind load docker-image [^;&|]*jimichi/client:dev [^;&|]*$`),
	regexp.MustCompile(`^docker image inspect [^;&|]*jimichi/client:dev$`),
	regexp.MustCompile(`^kubectl -n "\$NAMESPACE" run badca --image=jimichi/client:dev --restart=Never --overrides="\$overrides" >/dev/null$`),
}

// the seccomp profile of a client shares its name with the image
var clientProfile = regexp.MustCompile(`localhostProfile"?: "?jimichi/client\.json`)

func strayClients(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		// no more than the image pattern of clientRuns allows around the field
		line = strings.Trim(line, " \t")
		if strings.Contains(clientProfile.ReplaceAllString(line, ""), "jimichi/client") &&
			!slices.ContainsFunc(clientMentions, func(known *regexp.Regexp) bool { return known.MatchString(line) }) {
			out = append(out, line)
		}
	}
	return out
}

func TestStrayClientsAreFound(t *testing.T) {
	for _, line := range []string{
		"docker run --rm jimichi/client:dev -nodes a:1",
		"\tdocker run jimichi/client -nodes a:1",
		"kubectl run probe --image=jimichi/client:dev -- -nodes a:1",
		`kubectl -n "$NAMESPACE" run badca --image=jimichi/client:dev --restart=Never -- -nodes a:1`,
		"docker build -t jimichi/client:dev . && docker run jimichi/client:dev",
		"docker run --rm \\\n  jimichi/client:dev",
		"image: jimichi/client:old",
		"- run: docker run jimichi/client:dev",
	} {
		if got := strayClients(line); len(got) != 1 {
			t.Errorf("%q: %d stray clients, want 1", line, len(got))
		}
	}
}

// an image field is either read with its arguments or reported, whatever
// whitespace ends its line
func TestNoImageFieldIsSkipped(t *testing.T) {
	for _, tail := range []string{"", " ", "\t", " \t ", "\r", "\u00a0", " # note"} {
		text := "      - image: jimichi/client:dev" + tail + "\n        args: [\"-nodes\", \"a:1\"]\n"
		runs, stray := clientRuns(t, map[string]string{"extra.yaml": text}), strayClients(text)
		if len(runs)+len(stray) != 1 {
			t.Errorf("ending %q: read %v, reported %q, want one of the two", tail, runs, stray)
		}
		if blank := strings.Trim(tail, " \t") == ""; blank && !slices.Equal(runs["extra.yaml:1"], []string{"-nodes", "a:1"}) {
			t.Errorf("ending %q: read %v, want the arguments", tail, runs)
		}
	}
}

// -peer is the default of the client and stays in every command line of the
// stand: an older image under the same tag refuses it without -mode fixed, and
// without it sends its messages in the clear and says nothing. No node of the
// stand echoes
func TestEveryClientOfTheStandStatesTheSession(t *testing.T) {
	files := standFiles(t)
	runs := clientRuns(t, files)
	if len(runs) != 5 {
		t.Fatalf("%d clients, want two of deploy/base, two of deploy/vault and the one of a foreign anchor", len(runs))
	}
	for name, args := range runs {
		if !slices.Contains(args, "-peer") || flagValue(args, "-mailbox") == "" {
			t.Errorf("%s: no -peer or no -mailbox in %q", name, args)
		}
		for _, arg := range args {
			if flag, _, _ := strings.Cut(strings.TrimLeft(arg, "-"), "="); strings.HasPrefix(arg, "-") && (flag == "mode" || flag == "cover" || strings.HasPrefix(arg, "-peer=")) {
				t.Errorf("%s: %s in %q", name, arg, args)
			}
		}
	}
	// the client of a foreign anchor ends before any session
	renewals := 0
	for name, args := range runs {
		switch every := flagValue(args, "-renew-every"); {
		case every == "60s":
			renewals++
		case every != "" || !strings.Contains(name, "e2e.sh"):
			t.Errorf("%s renews the keys every %q, want 60s at both sides of a conversation", name, every)
		}
	}
	if renewals != 4 {
		t.Errorf("%d clients state the pause between renewals, want 4", renewals)
	}
	echo := regexp.MustCompile(`-exit["',\s=-]+echo`)
	for file, text := range files {
		if echo.MatchString(text) {
			t.Errorf("%s starts a node that echoes", file)
		}
		for _, line := range strayClients(text) {
			t.Errorf("%s: %q names the client image outside a checked start", file, line)
		}
	}
}

// every relay keeps a mailbox at the exit, so a client could end its chain on
// any of them; the e2e checks read the mailbox counters of each
func TestRelayManifestsRunTheMailbox(t *testing.T) {
	relays := 0
	for _, m := range manifests(t, "relay.yaml") {
		if m.kind != "Deployment" {
			continue
		}
		relays++
		hardened(t, m)
		explicitFlags(t, m)
		if got := flagValue(argsOf(t, m), "-exit"); got != "mailbox" {
			t.Errorf("%s: -exit %q, want mailbox", m.name, got)
		}
	}
	if relays != 5 {
		t.Fatalf("%d relay deployments, want five", relays)
	}
}

// scripts/e2e.sh and scripts/checks.sh read exact counters of every relay, and
// a relay tells none unless it is asked to
func TestRelayManifestsTellExactCounters(t *testing.T) {
	for _, m := range manifests(t, "relay.yaml") {
		if m.kind != "Deployment" {
			continue
		}
		if got := flagValue(argsOf(t, m), "-counters"); got != "exact" {
			t.Errorf("%s: -counters %q, want exact", m.name, got)
		}
	}
}

var (
	apiAddress = regexp.MustCompile(`(?m)^  apiServerAddress:\s*(\S+)\s*$`)
	apiPort    = regexp.MustCompile(`(?m)^  apiServerPort:\s*(\d+)\s*$`)
)

// certificate issuance trusts the path through the kube API, so the testbed
// keeps it on loopback, and on a port below the dynamic range 49152-65535,
// whose blocks Windows reserves after a restart
func TestKindClusterKeepsTheAPIServerOnLoopback(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "deploy", "kind", "cluster.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	addr, port := apiAddress.FindSubmatch(raw), apiPort.FindSubmatch(raw)
	if addr == nil || port == nil {
		t.Fatal("cluster.yaml does not set networking.apiServerAddress and apiServerPort")
	}
	if ip, err := netip.ParseAddr(string(addr[1])); err != nil || !ip.IsLoopback() {
		t.Errorf("apiServerAddress %s, want a loopback address", addr[1])
	}
	if p, err := strconv.Atoi(string(port[1])); err != nil || p < 1024 || p >= 49152 {
		t.Errorf("apiServerPort %s, want 1024 to 49151", port[1])
	}
}

// containerd of every node of the cluster hands an unlimited memlock limit to
// the pods before the first relay starts under -keymem all,lockall; a node that
// refuses stops the deployment
func TestDeploymentLiftsTheMemlockLimit(t *testing.T) {
	bin := t.TempDir()
	calls := filepath.Join(bin, "calls")
	docker := `#!/usr/bin/env bash
echo "$1 $2 ${*: -1}" >>"$DOCKER_CALLS"
[ "$2" != "${REFUSE:-}" ]
`
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(docker), 0o755); err != nil {
		t.Fatal(err)
	}
	lift := func(env ...string) (string, error) {
		cmd := fixture(t, bash(t), "-c", `. "$1"; . "$2"; lift_memlock`, "bash", script(t, "lib.sh"), script(t, "deploy.sh"))
		cmd.Env = append(append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "DOCKER_CALLS="+filepath.ToSlash(calls)), env...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	const nodes = "JIMICHI_HEALTHY_NODES=jimichi-control-plane\njimichi-worker"
	if out, err := lift(nodes); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	got, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	if want := "exec jimichi-control-plane jimichi-control-plane\nexec jimichi-worker jimichi-worker\n"; string(got) != want {
		t.Fatalf("docker calls %q, want %q", got, want)
	}
	if out, err := lift(nodes, "REFUSE=jimichi-control-plane"); err == nil || !strings.Contains(out, "on jimichi-control-plane could not be lifted") {
		t.Fatalf("a node that refuses: %v: %s", err, out)
	}
	if out, err := lift("JIMICHI_HEALTHY_NODES="); err == nil || !strings.Contains(out, "no nodes") {
		t.Fatalf("no nodes: %v: %s", err, out)
	}

	raw, err := os.ReadFile(script(t, "e2e.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	at := strings.Index(text, "\nlift_memlock || exit 1\n")
	if at < strings.Index(text, "\ndeployment_barrier\n") || at > strings.Index(text, "\nkubectl apply -f deploy/base/relay.yaml ") || at < 0 {
		t.Fatal("e2e.sh: want lift_memlock after the barrier, which names the nodes, and before the relays")
	}
}

// a node takes the search domain of the host unless the cluster says
// otherwise, and hands it to its pods
func TestKindNodesHaveNoSearchDomain(t *testing.T) {
	for _, name := range []string{"cluster.yaml", "ci.yaml"} {
		raw, err := os.ReadFile(filepath.Join("..", "deploy", "kind", name))
		if err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(`(?m)^networking:\n(?:  .*\n)*  dnsSearch: \[\]$`).MatchString(strings.ReplaceAll(string(raw), "\r\n", "\n")) {
			t.Errorf("%s: want networking.dnsSearch: []", name)
		}
	}
}

// the pods e2e.sh starts by hand take their images and resolve names as those
// of the manifests do
func TestHandStartedPodsFollowTheManifests(t *testing.T) {
	raw, err := os.ReadFile(script(t, "e2e.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{
		`"imagePullPolicy": "Never"`, `"dnsConfig": {"options": [{"name": "ndots", "value": "1"}]}`,
		"imagePullPolicy: Never", `dnsConfig: {options: [{name: ndots, value: "1"}]}`,
	} {
		if strings.Count(text, want) != 1 {
			t.Errorf("e2e.sh: want %s once", want)
		}
	}
	if strings.Contains(text, "IfNotPresent") {
		t.Error("e2e.sh lets a node pull an image")
	}
	// the control of check_confined resolves no name
	checks, err := os.ReadFile(script(t, "checks.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(checks), "      image: ") != 1 || strings.Count(string(checks), "imagePullPolicy: Never") != 1 {
		t.Error("checks.sh: want one pod, and no image a node would pull")
	}
}

func TestUpOrdersBuildBeforeCommonDeploymentWithoutPreload(t *testing.T) {
	makefile, err := os.ReadFile(filepath.Join("..", "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	up := regexp.MustCompile(`(?m)^up:\n((?:\t[^\n]*\n)+)`).FindStringSubmatch(strings.ReplaceAll(string(makefile), "\r\n", "\n"))
	if up == nil {
		t.Fatal("up has no explicitly sequenced recipe")
	}
	if got := strings.TrimSpace(up[1]); got != "$(MAKE) kind-up\n\t$(MAKE) images\n\t$(MAKE) deploy" {
		t.Fatalf("up must sequence kind-up, image build and shared deployment: %s", got)
	}
	e2e, err := os.ReadFile(script(t, "e2e.sh"))
	if err != nil {
		t.Fatal(err)
	}
	e2eText := strings.ReplaceAll(string(e2e), "\r\n", "\n")
	load := "kind load docker-image jimichi/relay:dev jimichi/client:dev"
	barrier := strings.Index(e2eText, "\ndeployment_barrier\n")
	if barrier < 0 || strings.Count(e2eText, load) != 1 || strings.Index(e2eText, load) < barrier {
		t.Fatal("common deployment must load selected images once after its barrier")
	}
	makeCommand, err := exec.LookPath("make")
	if err != nil {
		t.Log("make unavailable; recipe ordering and common load count checked directly")
		return
	}
	cmd := fixture(t, makeCommand, "--no-print-directory", "-n", "-j", "up")
	cmd.Dir = ".."
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make dry run: %v: %s", err, output)
	}
	text := string(output)
	cluster, build, deploy := strings.Index(text, "kind create cluster"), strings.Index(text, "docker build"), strings.Index(text, "bash scripts/e2e.sh")
	if cluster < 0 || build <= cluster || deploy <= build || strings.Count(text, "docker build") != 2 || strings.Count(text, "bash scripts/e2e.sh") != 1 || strings.Contains(text, "kind load") {
		t.Fatalf("unexpected up dry run ordering or count: %s", text)
	}
}

// a document without the comment lines that open it, with LF line ends
func body(text string) string {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for len(lines) > 0 && (strings.TrimSpace(lines[0]) == "" || strings.HasPrefix(lines[0], "#")) {
		lines = lines[1:]
	}
	return strings.TrimRight(strings.Join(lines, "\n"), "\n")
}

// the client of deploy/base as deploy/vault must hold it: these lines and only
// these differ, each at its place
func withVault(t *testing.T, base, claim string) string {
	t.Helper()
	var out []string
	inserted := map[string]int{}
	lines := strings.Split(base, "\n")
	for i, line := range lines {
		if line == "            limits: {cpu: 500m, memory: 128Mi}" {
			out = append(out, "            limits: {cpu: 500m, memory: 256Mi}",
				"      volumes:", "        - name: vault", "          persistentVolumeClaim: {claimName: "+claim+"}")
			inserted["volumes"]++
			continue
		}
		out = append(out, line)
		switch {
		case line == "        runAsGroup: 65532":
			out = append(out, "        fsGroup: 65532")
			inserted["fsGroup"]++
		case i+1 < len(lines) && strings.HasPrefix(line, "            - ") && lines[i+1] == "          securityContext:":
			out = append(out, `            - "-vault"`, `            - "/vault/peer.vault"`,
				"          volumeMounts:", "            - {name: vault, mountPath: /vault}")
			inserted["args"]++
		}
	}
	for _, what := range []string{"fsGroup", "args", "volumes"} {
		if inserted[what] != 1 {
			t.Fatalf("%s: the place of %s found %d times in deploy/base, want once", claim, what, inserted[what])
		}
	}
	return strings.Join(out, "\n")
}

// deploy/vault is deploy/base byte for byte except for the volume, its mount,
// -vault, fsGroup and the memory the stretch of a password takes
func TestVaultOverlayIsBasePlusTheVault(t *testing.T) {
	base, overlay := manifests(t, "client.yaml"), manifestsIn(t, "vault", "client.yaml")
	for _, c := range []string{"a", "b"} {
		name, claim := "Deployment/client-"+c, "vault-client-"+c
		b, okB := base[name]
		m, okM := overlay[name]
		if !okB || !okM {
			t.Fatalf("%s: in deploy/base %v, in deploy/vault %v", name, okB, okM)
		}
		if got, want := argsOf(t, m), append(argsOf(t, b), "-vault", "/vault/peer.vault"); !slices.Equal(got, want) {
			t.Errorf("%s: args %q, want those of deploy/base and -vault /vault/peer.vault", name, got)
		}
		if got, want := body(m.text), withVault(t, body(b.text), claim); got != want {
			t.Errorf("%s: the overlay differs from deploy/base beyond the vault:\n%s\nwant:\n%s", name, got, want)
		}
		confined(t, m, confinement(m))
		explicitFlags(t, m)
		labels := "{app: client, client: " + c + "}"
		if strings.Count(m.text, labels) != 3 || !strings.Contains(m.text, "matchLabels: "+labels) {
			t.Errorf("%s: want the labels and the selector %s", name, labels)
		}
		if strings.Contains(m.text, "ports:") {
			t.Errorf("%s: want no ports", name)
		}
		if strings.Count(m.text, "volumes:") != 1 || strings.Count(m.text, "- name: vault") != 1 ||
			strings.Count(m.text, "persistentVolumeClaim: {claimName: "+claim+"}") != 1 || strings.Count(m.text, "claimName:") != 1 {
			t.Errorf("%s: want one volume, the claim %s", name, claim)
		}
		if strings.Count(m.text, "volumeMounts:") != 1 || strings.Count(m.text, "mountPath:") != 1 ||
			strings.Count(m.text, "- {name: vault, mountPath: /vault}") != 1 {
			t.Errorf("%s: want one mount, the vault at /vault", name)
		}
	}
}

func TestVaultClaimsAreSmallAndDefault(t *testing.T) {
	overlay := manifestsIn(t, "vault", "client.yaml")
	claims := 0
	for _, m := range overlay {
		if m.kind != "PersistentVolumeClaim" {
			continue
		}
		claims++
		want := "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata:\n  name: " + m.name +
			"\n  namespace: jimichi\nspec:\n  accessModes: [ReadWriteOnce]\n  resources: {requests: {storage: 1Mi}}"
		if got := body(m.text); got != want {
			t.Errorf("%s:\n%s\nwant:\n%s", m.name, got, want)
		}
	}
	if claims != 2 {
		t.Errorf("%d claims in deploy/vault, want two", claims)
	}
	for _, c := range []string{"a", "b"} {
		m := overlay["Deployment/client-"+c]
		claim := regexp.MustCompile(`claimName: (\S+)\}`).FindStringSubmatch(m.text)
		if claim == nil || claim[1] != "vault-client-"+c {
			t.Errorf("client-%s: claim %q, want vault-client-%s", c, claim, c)
			continue
		}
		if _, ok := overlay["PersistentVolumeClaim/"+claim[1]]; !ok {
			t.Errorf("client-%s: the claim %s is not in deploy/vault", c, claim[1])
		}
	}
}

// a relay keeps nothing on a disk in any manifest, and no manifest mounts a
// directory of the node or a scratch volume
func TestNoRelayHasAVolume(t *testing.T) {
	root := filepath.Join("..", "deploy")
	var files []string
	err := filepath.WalkDir(root, func(file string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, file)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() && rel == "kind" {
			return filepath.SkipDir
		}
		if !d.IsDir() && strings.HasSuffix(rel, ".yaml") {
			files = append(files, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(files)
	if want := []string{"base/client.yaml", "base/network.yaml", "base/relay.yaml", "vault/client.yaml"}; !slices.Equal(files, want) {
		t.Fatalf("manifests %q, want %q: a new one is checked here first", files, want)
	}
	relayLabel := regexp.MustCompile(`\bapp: relay\b`)
	relays := 0
	for _, file := range files {
		dir, name := path.Split(file)
		for _, m := range manifestsIn(t, strings.TrimSuffix(dir, "/"), name) {
			if strings.Contains(m.text, "hostPath:") || strings.Contains(m.text, "emptyDir:") {
				t.Errorf("%s %s: want no hostPath and no emptyDir", file, m.name)
			}
			if !relayLabel.MatchString(m.text) || m.kind == "NetworkPolicy" {
				continue
			}
			if dir == "vault/" {
				t.Errorf("%s: a relay %s in deploy/vault", file, m.name)
			}
			if m.kind == "Deployment" {
				relays++
			}
			if strings.Contains(m.text, "volumes:") || strings.Contains(m.text, "volumeMounts:") {
				t.Errorf("%s %s: a relay has a volume", file, m.name)
			}
		}
	}
	if relays != 5 {
		t.Errorf("%d relay deployments under deploy/, want five", relays)
	}
}

// the demonstration with -vault runs on the testbed of a developer only
func TestVaultDemoStaysOutOfCI(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	makefile := strings.ReplaceAll(string(raw), "\r\n", "\n")
	target := regexp.MustCompile(`(?m)^vault-demo:\n((?:\t[^\n]*\n)+)`).FindStringSubmatch(makefile)
	if target == nil || target[1] != "\tbash scripts/vault.sh\n" {
		t.Errorf("Makefile: want the target vault-demo with the one recipe line bash scripts/vault.sh, got %q", target)
	}
	phony := regexp.MustCompile(`(?m)^\.PHONY:(.*)$`).FindStringSubmatch(makefile)
	if phony == nil || !slices.Contains(strings.Fields(phony[1]), "vault-demo") {
		t.Error("Makefile: vault-demo is not .PHONY")
	}
	workflows, err := filepath.Glob(filepath.Join("..", ".github", "workflows", "*"))
	if err != nil || len(workflows) == 0 {
		t.Fatalf("no CI workflows: %v", err)
	}
	for _, file := range workflows {
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, word := range []string{"vault-demo", "vault.sh", "deploy/vault"} {
			if strings.Contains(string(text), word) {
				t.Errorf("%s mentions %s: the demonstration is not part of CI", filepath.Base(file), word)
			}
		}
	}
}

// a redeploy builds offline once the base images are cached: no syntax
// directive pulls a frontend, and every stage starts from a pinned digest
func TestDockerfileBuildsFromCachedImages(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	directive := regexp.MustCompile(`(?im)^#\s*syntax\s*=`)
	if directive.Match(raw) {
		t.Error("Dockerfile: a syntax directive pulls the frontend from a registry")
	}
	from := regexp.MustCompile(`(?im)^FROM\s+(?:--\S+\s+)*(\S+)`)
	froms := from.FindAllSubmatch(raw, -1)
	if len(froms) == 0 {
		t.Fatal("Dockerfile: no FROM")
	}
	stages := map[string]bool{}
	stage := regexp.MustCompile(`(?im)^FROM\s.*\sAS\s+(\S+)\s*$`)
	for _, m := range stage.FindAllSubmatch(raw, -1) {
		stages[strings.ToLower(string(m[1]))] = true
	}
	pinned := regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	for _, m := range froms {
		image := string(m[1])
		if stages[strings.ToLower(image)] {
			continue
		}
		if !pinned.MatchString(image) {
			t.Errorf("Dockerfile: FROM %s is not pinned by digest", image)
		}
	}
}

// a cache mount is one directory for every build of the machine, whatever the
// project: an image is built from its own layers alone, and the modules are
// held to go.sum in the step that compiles them
func TestDockerfileSharesNoCacheWithOtherBuilds(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	text := regexp.MustCompile(`\\\r?\n\s*`).ReplaceAllString(string(raw), "")
	if strings.Contains(text, "--mount") {
		t.Error("Dockerfile: a mount brings in what is not in its layers")
	}
	builds := 0
	for _, line := range strings.Split(text, "\n") {
		if !strings.Contains(line, "go build") {
			continue
		}
		builds++
		if !regexp.MustCompile(`^RUN go mod verify && .*\bgo build `).MatchString(line) {
			t.Errorf("Dockerfile: %q does not verify the modules right before the build", line)
		}
	}
	if builds != 1 {
		t.Errorf("Dockerfile: %d build steps, want one", builds)
	}
}

// a network profile is a condition of the stand: netem goes onto the veth of
// a pod from outside, and no manifest of deploy/ grants a pod the capability
func TestNoManifestGrantsNetAdmin(t *testing.T) {
	err := filepath.WalkDir(filepath.Join("..", "deploy"), func(file string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		text, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		if strings.Contains(string(text), "NET_ADMIN") {
			t.Errorf("%s grants NET_ADMIN", file)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// the flag package takes -delay and --delay alike
var delayFlag = regexp.MustCompile(`(^|[\s"'\[,])--?delay\b`)

func TestDelayFlagPatternTakesBothSpellings(t *testing.T) {
	for text, want := range map[string]bool{
		`args: ["-period", "190ms", "-delay", "10ms"]`: true,
		`args: ["--delay=10ms"]`:                       true,
		`relay -delay=33ms`:                            true,
		`relay --delay 33ms`:                           true,
		"- -delay\n- 10ms":                             true,
		"- --delay\n- 10ms":                            true,
		`tc qdisc add dev eth0 root netem delay 10ms`:  false,
		`args: ["-period", "190ms"]`:                   false,
		`node-delay: 0`:                                false,
	} {
		if got := delayFlag.MatchString(text); got != want {
			t.Errorf("%q: match %v, want %v", text, got, want)
		}
	}
}

// the node delay is a measure of block 1 only: the stand's client window for
// -peer has no term for it, so no manifest turns it on
func TestNoManifestTurnsOnTheNodeDelay(t *testing.T) {
	err := filepath.WalkDir(filepath.Join("..", "deploy"), func(file string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		text, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		if delayFlag.Match(text) {
			t.Errorf("%s passes -delay", file)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
