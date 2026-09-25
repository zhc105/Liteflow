set(libev_INCLUDES "${LITEFLOW_TOPLEVEL_DIR}/3rd/libev")
set(libcares_INCLUDES "${LITEFLOW_TOPLEVEL_DIR}/3rd/c-ares/include")
set(jsonparser_INCLUDES "${LITEFLOW_TOPLEVEL_DIR}/3rd/json-parser")
set(libcommon_INCLUDES "${LITEFLOW_TOPLEVEL_DIR}/common")
set(jsonparser_SOURCE "${LITEFLOW_TOPLEVEL_DIR}/3rd/json-parser/json.c")

# Generating git-rev.c
file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/gen)
find_program(GIT_EXECUTABLE git DOC "Git version control")
# The 'real' git information file
SET(GITREV_BARE_FILE git-rev.c)
# The temporary git information file
SET(GITREV_BARE_TMP git-rev-tmp.c)
SET(GITREV_FILE ${CMAKE_CURRENT_BINARY_DIR}/gen/${GITREV_BARE_FILE})
SET(GITREV_TMP ${CMAKE_CURRENT_BINARY_DIR}/gen/${GITREV_BARE_TMP})

ADD_CUSTOM_COMMAND(
  OUTPUT ${GITREV_TMP} ${GITREV_FILE}
  COMMAND ${CMAKE_COMMAND} -E echo_append "#define GIT_BRANCH_STR " > ${GITREV_TMP}
  # If no tag in current repo, use short hash instead. Otherwise build would fail in a new
  # cloned repo which has not cloned any tag.
  COMMAND sh -c "${GIT_EXECUTABLE} describe --tags --dirty=-unclean 2>/dev/null || ${GIT_EXECUTABLE} rev-parse --short HEAD" >> ${GITREV_TMP}
  COMMAND ${CMAKE_COMMAND} -E echo "#define STR(S) #S" >> ${GITREV_TMP}
  COMMAND ${CMAKE_COMMAND} -E echo "#define XSTR(S) STR(S)" >> ${GITREV_TMP}
  COMMAND ${CMAKE_COMMAND} -E echo "const char* liteflow_version = \"liteflow.git/\" XSTR(GIT_BRANCH_STR);" >> ${GITREV_TMP}
  COMMAND ${CMAKE_COMMAND} -E copy_if_different ${GITREV_TMP} ${GITREV_FILE}
  COMMAND ${CMAKE_COMMAND} -E remove ${GITREV_TMP}
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
  VERBATIM
)

message(STATUS "Includes: ${jsonparser_INCLUDES} ${libcares_INCLUDES} ${libev_INCLUDES} ${libcommon_INCLUDES}")
add_executable(liteflow
            main.c
            liteflow.c
            tcp.c
            udp.c
            litedt.c
            retrans.c
            ctrl.c
            fec.c
            config.c
            ${jsonparser_SOURCE}
            ${GITREV_FILE}
)

add_dependencies(liteflow ev)
add_dependencies(liteflow c-ares)
add_dependencies(liteflow common)
target_include_directories(liteflow PRIVATE ${jsonparser_INCLUDES} ${libcares_INCLUDES} ${libev_INCLUDES} ${libcommon_INCLUDES})

# argp lives in a separate library on some platforms and inside libc on others:
# musl needs argp-standalone, Cygwin has its own libargp, and glibc provides argp
# itself and ships no such library at all. Ask the linker instead of guessing from
# the platform name, because -largp is a hard error wherever the library is absent.
include(CheckLibraryExists)
check_library_exists(argp argp_parse "" HAVE_LIBARGP)
if(HAVE_LIBARGP)
    message(STATUS "Found a separate libargp: linking it")
    set(ARGP_LIB argp)
else()
    message(STATUS "No separate libargp: argp comes from libc")
    set(ARGP_LIB "")
endif()

target_link_libraries(liteflow c-ares ev common m ${ARGP_LIB})

add_executable(litedt_test
    litedt_test.c
    litedt.c
    retrans.c
    ctrl.c
    fec.c
    config.c
    ${jsonparser_SOURCE}
)

add_dependencies(litedt_test common)
target_include_directories(litedt_test PRIVATE ${jsonparser_INCLUDES} ${libcommon_INCLUDES} ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(litedt_test common m ${ARGP_LIB})

install(TARGETS liteflow
        RUNTIME DESTINATION bin)
