load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "oomkiller",
    srcs = [
        "cgroup_stat.go",
        "meminfo.go",
        "oomkiller.go",
    ],
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/fd",
        "//pkg/hostarch",
        "//pkg/log",
        "//pkg/metric",
        "//pkg/sentry/kernel",
        "//pkg/sentry/mm",
        "//pkg/sentry/usage",
        "//pkg/sync",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "oomkiller_test",
    size = "small",
    srcs = ["oomkiller_test.go"],
    embed = [":oomkiller"],
    deps = [
        "//pkg/fd",
        "//pkg/hostarch",
        "//pkg/memutil",
        "//pkg/sentry/kernel",
        "//pkg/sentry/pgalloc",
        "//pkg/sentry/usage",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
