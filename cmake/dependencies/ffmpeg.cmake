#
# Loads FFmpeg pre-compiled binaries from GitHub releases or a user-specified path
#
include_guard(GLOBAL)

# ffmpeg pre-compiled binaries
if(NOT DEFINED FFMPEG_PREPARED_BINARIES)
    # Set platform-specific libraries
    if(WIN32)
        set(FFMPEG_PLATFORM_LIBRARIES mfplat ole32 strmiids mfuuid vpl)
    elseif(FREEBSD)
        # numa is not available on FreeBSD
        set(FFMPEG_PLATFORM_LIBRARIES va va-drm va-x11 X11)
    elseif(UNIX AND NOT APPLE)
        set(FFMPEG_PLATFORM_LIBRARIES numa va va-drm va-x11 X11)
    endif()

    # Update this release and its checksum together with the build-deps gitlink.
    # Keeping the release in source also supports shallow clones and source archives.
    set(FFMPEG_BUILD_DEPS_COMMIT "a1fe2841cbc0d8c4501a1006d2d1cb88f219cc8c")
    set(FFMPEG_RELEASE_TAG "v2026.910.121303")
    if(EXISTS "${CMAKE_SOURCE_DIR}/.git")
        execute_process(
            COMMAND git -C "${CMAKE_SOURCE_DIR}" rev-parse HEAD:third-party/build-deps
            RESULT_VARIABLE FFMPEG_GIT_RESULT
            OUTPUT_VARIABLE FFMPEG_BUILD_DEPS_GITLINK
            OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET
        )
        if(NOT FFMPEG_GIT_RESULT STREQUAL "0" OR
           NOT FFMPEG_BUILD_DEPS_GITLINK STREQUAL FFMPEG_BUILD_DEPS_COMMIT)
            message(FATAL_ERROR
                "Cannot verify the FFmpeg pin ${FFMPEG_RELEASE_TAG}: expected build-deps gitlink "
                "${FFMPEG_BUILD_DEPS_COMMIT}, found '${FFMPEG_BUILD_DEPS_GITLINK}'. "
                "Use a readable checkout at the pinned revision, update the release and checksum with "
                "the gitlink, or set FFMPEG_PREPARED_BINARIES to verified custom libraries.")
        endif()
    endif()

    if(DEFINED FFMPEG_RELEASE_ASSET_NAME)
        set(FFMPEG_ARCHIVE_NAME "${FFMPEG_RELEASE_ASSET_NAME}")
    else()
        set(FFMPEG_ARCHIVE_NAME "${CMAKE_SYSTEM_NAME}-${CMAKE_SYSTEM_PROCESSOR}-ffmpeg.tar.gz")
    endif()
    if(NOT FFMPEG_ARCHIVE_NAME MATCHES "^[a-zA-Z0-9_.+-]+[.]tar[.]gz$")
        message(FATAL_ERROR "FFMPEG_RELEASE_ASSET_NAME must be a .tar.gz release filename, without directories.")
    endif()

    set(FFMPEG_VERSION_DIR "${CMAKE_BINARY_DIR}/_deps/ffmpeg-${FFMPEG_RELEASE_TAG}")
    set(FFMPEG_ARCHIVE_PATH "${FFMPEG_VERSION_DIR}/${FFMPEG_ARCHIVE_NAME}")
    set(FFMPEG_DOWNLOAD_URL
        "https://github.com/LizardByte/build-deps/releases/download/${FFMPEG_RELEASE_TAG}/${FFMPEG_ARCHIVE_NAME}")
    set(FFMPEG_ARCHIVE_INPUT "${FFMPEG_ARCHIVE_PATH}")
    if(NOT EXISTS "${FFMPEG_ARCHIVE_PATH}")
        set(FFMPEG_ARCHIVE_INPUT "${FFMPEG_ARCHIVE_PATH}.part")
        message(STATUS "Downloading pinned FFmpeg archive from ${FFMPEG_DOWNLOAD_URL}")
        file(DOWNLOAD "${FFMPEG_DOWNLOAD_URL}" "${FFMPEG_ARCHIVE_INPUT}"
            TLS_VERIFY ON STATUS FFMPEG_DOWNLOAD_STATUS TIMEOUT 300)
        list(GET FFMPEG_DOWNLOAD_STATUS 0 FFMPEG_DOWNLOAD_STATUS_CODE)
        if(NOT FFMPEG_DOWNLOAD_STATUS_CODE EQUAL 0)
            list(GET FFMPEG_DOWNLOAD_STATUS 1 FFMPEG_DOWNLOAD_STATUS_MESSAGE)
            message(FATAL_ERROR
                "Could not download pinned FFmpeg archive ${FFMPEG_DOWNLOAD_URL}: "
                "${FFMPEG_DOWNLOAD_STATUS_MESSAGE}. Reconnect and retry, put the pinned archive at "
                "${FFMPEG_ARCHIVE_PATH}, or set FFMPEG_PREPARED_BINARIES to verified custom libraries.")
        endif()
    endif()

    if(FFMPEG_ARCHIVE_NAME STREQUAL "Linux-x86_64-ffmpeg.tar.gz")
        file(SHA256 "${FFMPEG_ARCHIVE_INPUT}" FFMPEG_ARCHIVE_SHA256)
        if(NOT FFMPEG_ARCHIVE_SHA256 STREQUAL "496d2bbb674d01e6033e31b9dfc15cbc9dc1494e882a4505f6ab1e03f75b385c")
            message(FATAL_ERROR
                "SHA-256 mismatch for pinned FFmpeg archive ${FFMPEG_ARCHIVE_INPUT} "
                "(got ${FFMPEG_ARCHIVE_SHA256}). Remove that file and retry the pinned download.")
        endif()
    endif()
    if(NOT FFMPEG_ARCHIVE_INPUT STREQUAL FFMPEG_ARCHIVE_PATH)
        file(RENAME "${FFMPEG_ARCHIVE_INPUT}" "${FFMPEG_ARCHIVE_PATH}")
    endif()

    # Only the pinned archive is a cache input. Recreate its extraction rather
    # than trusting libraries left by an earlier configure.
    set(FFMPEG_EXTRACT_DIR "${FFMPEG_ARCHIVE_PATH}.extracted")
    set(FFMPEG_PREPARED_BINARIES "${FFMPEG_EXTRACT_DIR}/ffmpeg")
    file(REMOVE_RECURSE "${FFMPEG_EXTRACT_DIR}")
    file(ARCHIVE_EXTRACT INPUT "${FFMPEG_ARCHIVE_PATH}" DESTINATION "${FFMPEG_EXTRACT_DIR}")
    if(NOT EXISTS "${FFMPEG_PREPARED_BINARIES}/lib/libavcodec.a")
        message(FATAL_ERROR
            "Pinned FFmpeg archive ${FFMPEG_ARCHIVE_PATH} did not contain ffmpeg/lib/libavcodec.a. "
            "Remove the cached archive and retry, or set FFMPEG_PREPARED_BINARIES to verified custom libraries.")
    endif()
    message(STATUS "Using pinned FFmpeg ${FFMPEG_RELEASE_TAG}, asset ${FFMPEG_ARCHIVE_NAME}")

    # Set FFmpeg libraries
    if(EXISTS "${FFMPEG_PREPARED_BINARIES}/lib/libhdr10plus.a")
        set(HDR10_PLUS_LIBRARY "${FFMPEG_PREPARED_BINARIES}/lib/libhdr10plus.a")
    endif()

    set(FFMPEG_LIBRARIES
        "${FFMPEG_PREPARED_BINARIES}/lib/libavcodec.a"
        "${FFMPEG_PREPARED_BINARIES}/lib/libswscale.a"
        "${FFMPEG_PREPARED_BINARIES}/lib/libavutil.a"
        "${FFMPEG_PREPARED_BINARIES}/lib/libcbs.a"
        "${FFMPEG_PREPARED_BINARIES}/lib/libSvtAv1Enc.a"
        "${FFMPEG_PREPARED_BINARIES}/lib/libx264.a"
        "${FFMPEG_PREPARED_BINARIES}/lib/libx265.a"
        ${HDR10_PLUS_LIBRARY}
        ${FFMPEG_PLATFORM_LIBRARIES}
    )
else()
    # User provided FFMPEG_PREPARED_BINARIES path
    message(STATUS "Using user-specified FFmpeg binaries at ${FFMPEG_PREPARED_BINARIES}")

    # Set platform-specific libraries
    if(NOT DEFINED FFMPEG_PLATFORM_LIBRARIES)
        if(WIN32)
            set(FFMPEG_PLATFORM_LIBRARIES mfplat ole32 strmiids mfuuid vpl)
        elseif(FREEBSD)
            set(FFMPEG_PLATFORM_LIBRARIES va va-drm va-x11 X11)
        elseif(UNIX AND NOT APPLE)
            set(FFMPEG_PLATFORM_LIBRARIES numa va va-drm va-x11 X11)
        endif()
    endif()

    # Set base FFmpeg libraries (always required)
    set(FFMPEG_LIBRARIES
        "${FFMPEG_PREPARED_BINARIES}/lib/libavcodec.a"
        "${FFMPEG_PREPARED_BINARIES}/lib/libswscale.a"
        "${FFMPEG_PREPARED_BINARIES}/lib/libavutil.a"
        "${FFMPEG_PREPARED_BINARIES}/lib/libcbs.a"
    )

    # Add optional libraries if they exist (e.g., from prebuilt packages)
    if(EXISTS "${FFMPEG_PREPARED_BINARIES}/lib/libSvtAv1Enc.a")
        list(APPEND FFMPEG_LIBRARIES "${FFMPEG_PREPARED_BINARIES}/lib/libSvtAv1Enc.a")
    endif()
    if(EXISTS "${FFMPEG_PREPARED_BINARIES}/lib/libx264.a")
        list(APPEND FFMPEG_LIBRARIES "${FFMPEG_PREPARED_BINARIES}/lib/libx264.a")
    endif()
    if(EXISTS "${FFMPEG_PREPARED_BINARIES}/lib/libx265.a")
        list(APPEND FFMPEG_LIBRARIES "${FFMPEG_PREPARED_BINARIES}/lib/libx265.a")
    endif()
    if(EXISTS "${FFMPEG_PREPARED_BINARIES}/lib/libhdr10plus.a")
        list(APPEND FFMPEG_LIBRARIES "${FFMPEG_PREPARED_BINARIES}/lib/libhdr10plus.a")
    endif()

    # Add platform libraries
    list(APPEND FFMPEG_LIBRARIES ${FFMPEG_PLATFORM_LIBRARIES})
endif()

set(FFMPEG_INCLUDE_DIRS "${FFMPEG_PREPARED_BINARIES}/include")
