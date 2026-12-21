load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "oomkiller",
    srcs = ["oomkiller.go"],
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/hostarch",
        "//pkg/log",
        "//pkg/metric",
        "//pkg/sentry/kernel",
        "//pkg/sentry/mm",
        "//pkg/sentry/usage",
        "//pkg/sync",
    ],
)

go_test(
    name = "oomkiller_test",
    size = "small",
    srcs = ["oomkiller_test.go"],
    embed = [":oomkiller"],
    deps = [
        "//pkg/hostarch",
        "//pkg/sentry/kernel",
    ],
)
