package runtime

import "runtime"

const PinnedBuildTag = "b12823"

type AssetSpec struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

type RuntimeBundle struct {
	BuildTag string      `json:"build_tag"`
	Backend  string      `json:"backend"`
	Assets   []AssetSpec `json:"assets"`
}

var pinnedAssets = map[string]RuntimeBundle{
	"windows/amd64/cuda": {
		BuildTag: PinnedBuildTag,
		Backend:  "cuda",
		Assets: []AssetSpec{
			{
				Name:   "llama-b12823-bin-win-cuda-12.4-x64.zip",
				URL:    "https://github.com/ggml-org/llama.cpp/releases/download/b12823/llama-b12823-bin-win-cuda-12.4-x64.zip",
				SHA256: "5e850de49760bf246dd6a080a3a8a6cbc5d230ba0fda315a97a0570312b6f1d8",
			},
			{
				Name:   "cudart-llama-bin-win-cuda-12.4-x64.zip",
				URL:    "https://github.com/ggml-org/llama.cpp/releases/download/b12823/cudart-llama-bin-win-cuda-12.4-x64.zip",
				SHA256: "8c79a9b226de4b3cacfd1f83d24f962d0773be79f1e7b75c6af4ded7e32ae1d6",
			},
		},
	},
	"windows/amd64/vulkan": {
		BuildTag: PinnedBuildTag,
		Backend:  "vulkan",
		Assets: []AssetSpec{
			{
				Name:   "llama-b12823-bin-win-vulkan-x64.zip",
				URL:    "https://github.com/ggml-org/llama.cpp/releases/download/b12823/llama-b12823-bin-win-vulkan-x64.zip",
				SHA256: "57f0d96e28222142112cd47e49b6c3519b0df692caa837e2f7239456f1781110",
			},
		},
	},
	"windows/amd64/cpu": {
		BuildTag: PinnedBuildTag,
		Backend:  "cpu",
		Assets: []AssetSpec{
			{
				Name:   "llama-b12823-bin-win-cpu-x64.zip",
				URL:    "https://github.com/ggml-org/llama.cpp/releases/download/b12823/llama-b12823-bin-win-cpu-x64.zip",
				SHA256: "1988ce5b0945f404b19c7dd7778ce64a489983f7ee0f9b0957c016496d380a91",
			},
		},
	},
	"darwin/arm64/metal": {
		BuildTag: PinnedBuildTag,
		Backend:  "metal",
		Assets: []AssetSpec{
			{
				Name:   "llama-b12823-bin-macos-arm64.tar.gz",
				URL:    "https://github.com/ggml-org/llama.cpp/releases/download/b12823/llama-b12823-bin-macos-arm64.tar.gz",
				SHA256: "709005367a1fa0e3bc025355a956b8cdb0e9eeea70f70ed9e9c5b1a04fff483a",
			},
		},
	},
	"linux/amd64/cuda": {
		BuildTag: PinnedBuildTag,
		Backend:  "cuda",
		Assets: []AssetSpec{
			{
				Name:   "llama-b12823-bin-ubuntu-cuda-12.8-x64.tar.gz",
				URL:    "https://github.com/ggml-org/llama.cpp/releases/download/b12823/llama-b12823-bin-ubuntu-cuda-12.8-x64.tar.gz",
				SHA256: "c6c3e6d604df5518f16054e17c1a6a7e164317a7e47c1209a16e6e68b42cb032",
			},
			{
				Name:   "cudart-llama-b12823-bin-ubuntu-cuda-12.8-x64.tar.gz",
				URL:    "https://github.com/ggml-org/llama.cpp/releases/download/b12823/cudart-llama-b12823-bin-ubuntu-cuda-12.8-x64.tar.gz",
				SHA256: "4f47068e8b6f357fe205cbcae25b7a8e5582b0a703346bebfd9b18f8e8f08c4e",
			},
		},
	},
	"linux/amd64/rocm": {
		BuildTag: PinnedBuildTag,
		Backend:  "rocm",
		Assets: []AssetSpec{
			{
				Name:   "llama-b12823-bin-ubuntu-rocm-10.0-x64.tar.gz",
				URL:    "https://github.com/ggml-org/llama.cpp/releases/download/b12823/llama-b12823-bin-ubuntu-rocm-10.0-x64.tar.gz",
				SHA256: "248c46a8296b975ebc0d55733856f73b770efab9aabed3c2b2c9e6d9151f6934",
			},
		},
	},
	"linux/amd64/vulkan": {
		BuildTag: PinnedBuildTag,
		Backend:  "vulkan",
		Assets: []AssetSpec{
			{
				Name:   "llama-b12823-bin-ubuntu-vulkan-x64.tar.gz",
				URL:    "https://github.com/ggml-org/llama.cpp/releases/download/b12823/llama-b12823-bin-ubuntu-vulkan-x64.tar.gz",
				SHA256: "760732581b5034f459810c582f7271cb931c392f34f46b237697d11369a117a7",
			},
		},
	},
	"linux/amd64/cpu": {
		BuildTag: PinnedBuildTag,
		Backend:  "cpu",
		Assets: []AssetSpec{
			{
				Name:   "llama-b12823-bin-ubuntu-x64.tar.gz",
				URL:    "https://github.com/ggml-org/llama.cpp/releases/download/b12823/llama-b12823-bin-ubuntu-x64.tar.gz",
				SHA256: "7f5a7c2ea9fe5b4ec3ef2af1ece4841f7dd9d82d07f8f96e6f0b4ac4ec46e16e",
			},
		},
	},
	"linux/arm64/vulkan": {
		BuildTag: PinnedBuildTag,
		Backend:  "vulkan",
		Assets: []AssetSpec{
			{
				Name:   "llama-b12823-bin-ubuntu-vulkan-arm64.tar.gz",
				URL:    "https://github.com/ggml-org/llama.cpp/releases/download/b12823/llama-b12823-bin-ubuntu-vulkan-arm64.tar.gz",
				SHA256: "b1c3950459d1eebe6ec31276d2934456c25f0fed83fe0313afa9e19ab64bab6e",
			},
		},
	},
	"linux/arm64/cpu": {
		BuildTag: PinnedBuildTag,
		Backend:  "cpu",
		Assets: []AssetSpec{
			{
				Name:   "llama-b12823-bin-ubuntu-arm64.tar.gz",
				URL:    "https://github.com/ggml-org/llama.cpp/releases/download/b12823/llama-b12823-bin-ubuntu-arm64.tar.gz",
				SHA256: "b4cb1daa9f11e562820f730eca456e3b6b5045e48f62fca3f23b27a81b86e03e",
			},
		},
	},
}

func ResolveBundle(preferredBackend string) (RuntimeBundle, bool) {
	key := runtime.GOOS + "/" + runtime.GOARCH + "/" + preferredBackend
	if b, ok := pinnedAssets[key]; ok {
		return b, true
	}
	fallback := runtime.GOOS + "/" + runtime.GOARCH + "/cpu"
	b, ok := pinnedAssets[fallback]
	return b, ok
}
