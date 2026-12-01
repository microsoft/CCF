// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/ds/logger.h"
#include "ccf/ds/nonstd.h"

#include <charconv>
#include <cmath>
#include <format>
#include <limits>
#include <nlohmann/json.hpp>
#include <string>
#include <utility>

namespace ccf::ds
{
  // Inspired by CLI11's AsNumberWithUnit
  class UnitStringConverter
  {
  public:
    template <class F, typename T>
    static size_t convert(
      const std::string_view& input,
      std::map<std::string_view, T>& mapping,
      F&& f) // NOLINT(cppcoreguidelines-missing-std-forward)
    {
      if (input.empty())
      {
        throw std::logic_error("Cannot convert empty unit string");
      }

      const auto* unit_begin = input.end();
      while (unit_begin > input.begin() && std::isalpha(*(unit_begin - 1)))
      {
        unit_begin--;
      }

      auto unit = std::string(unit_begin, input.end());
      ccf::nonstd::to_lower(unit);
      auto value = std::string_view(input.begin(), unit_begin);
      while (!value.empty() && value.back() == ' ')
      {
        value.remove_suffix(1);
      }

      size_t ret = 0;
      auto res =
        std::from_chars(value.data(), value.data() + value.size(), ret);
      if (res.ec != std::errc() || res.ptr != value.data() + value.size())
      {
        throw std::logic_error(std::format(
          "Could not convert value from unit string \"{}\"", input));
      }

      if (unit.empty())
      {
        return ret;
      }

      auto factor = mapping.find(unit);
      if (factor == mapping.end())
      {
        // Return list of allowed units
        std::string allowed_units_str;
        for (auto it = mapping.begin(); it != mapping.end(); ++it)
        {
          allowed_units_str += it->first;
          if (std::next(it) != mapping.end())
          {
            allowed_units_str += ", ";
          }
        }
        throw std::logic_error(std::format(
          "Unit {} is invalid. Allowed: {}", unit, allowed_units_str));
      }

      return f(ret, factor->second);
    }
  };

  static size_t convert_size_string(const std::string_view& input)
  {
    std::map<std::string_view, size_t> size_suffix_to_power = {
      {"b", 0}, {"kb", 1}, {"mb", 2}, {"gb", 3}, {"tb", 4}, {"pb", 5}};

    return UnitStringConverter::convert(
      input, size_suffix_to_power, [](size_t value, size_t power) {
        constexpr size_t base = 1024;
        size_t factor = 1;
        for (size_t i = 0; i < power; ++i)
        {
          if (factor > std::numeric_limits<size_t>::max() / base)
          {
            throw std::logic_error("Size string unit multiplier is too large");
          }
          factor *= base;
        }

        if (value > std::numeric_limits<size_t>::max() / factor)
        {
          throw std::logic_error(std::format(
            "Size string value {} with multiplier {} exceeds the largest "
            "representable size",
            value,
            factor));
        }

        return value * factor;
      });
  }

  static size_t convert_time_string(const std::string_view& input)
  {
    std::map<std::string_view, size_t> unit_to_us = {
      {"", 1},
      {"us", 1},
      {"ms", 1'000},
      {"s", 1'000'000},
      {"min", 60'000'000},
      {"h", 3'600'000'000}};

    return UnitStringConverter::convert(
      input, unit_to_us, [](size_t value, size_t factor) {
        if (value > std::numeric_limits<size_t>::max() / factor)
        {
          throw std::logic_error(std::format(
            "Time string value {} with multiplier {} exceeds the largest "
            "representable duration",
            value,
            factor));
        }

        return value * factor;
      });
  }

  struct UnitString
  {
    std::string str;

    UnitString() = default;

    UnitString(const std::string_view& str_) : str(str_) {}

    bool operator==(const UnitString&) const = default;
  };

  inline void to_json(nlohmann::json& j, const UnitString& s)
  {
    j = s.str;
  }

  struct SizeString : UnitString
  {
    size_t value = 0;

    SizeString() = default;

    SizeString(const std::string_view& str_) :
      UnitString(str_),
      value(convert_size_string(str_))
    {}

    SizeString(const char* str_) :
      UnitString(str_),
      value(convert_size_string(str_))
    {}

    operator size_t() const
    {
      return value;
    }

    [[nodiscard]] size_t count_bytes() const
    {
      return value;
    }
  };

  inline void from_json(const nlohmann::json& j, SizeString& s)
  {
    s = j.get<std::string_view>();
  }

  inline std::string schema_name(
    [[maybe_unused]] const SizeString* size_string_type)
  {
    return "SizeString";
  }

  inline void fill_json_schema(
    nlohmann::json& schema, [[maybe_unused]] const SizeString* size_string_type)
  {
    schema["type"] = "string";
    schema["pattern"] = "^[0-9]+(B|KB|MB|GB|TB|PB)?$";
  }

  struct TimeString : UnitString
  {
    std::chrono::microseconds value = {};

    TimeString() = default;

    TimeString(const std::string_view& str_) :
      UnitString(str_),
      value(to_microseconds(str_))
    {}

    static std::chrono::microseconds to_microseconds(
      const std::string_view& str_)
    {
      const auto us = convert_time_string(str_);
      constexpr auto max_us =
        static_cast<size_t>(std::chrono::microseconds::max().count());
      if (us > max_us)
      {
        throw std::logic_error(std::format(
          "Time string \"{}\" exceeds maximum representable microseconds",
          str_));
      }
      return std::chrono::microseconds(us);
    }

    operator std::chrono::microseconds() const
    {
      return value;
    }

    operator std::chrono::milliseconds() const
    {
      return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::microseconds(*this));
    }

    operator std::chrono::seconds() const
    {
      return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::microseconds(*this));
    }

    [[nodiscard]] size_t count_ms() const
    {
      return std::chrono::milliseconds(*this).count();
    }

    [[nodiscard]] size_t count_s() const
    {
      return std::chrono::seconds(*this).count();
    }
  };

  inline void from_json(const nlohmann::json& j, TimeString& s)
  {
    s = j.get<std::string_view>();
  }

  inline std::string schema_name(
    [[maybe_unused]] const TimeString* time_string_type)
  {
    return "TimeString";
  }

  inline void fill_json_schema(
    nlohmann::json& schema, [[maybe_unused]] const TimeString* time_string_type)
  {
    schema["type"] = "string";
    schema["pattern"] = "^[0-9]+(us|ms|s|min|h)?$";
  }
}

template <>
struct std::formatter<ccf::ds::SizeString>
{
  template <typename ParseContext>
  constexpr auto parse(ParseContext& ctx)
  {
    return ctx.begin();
  }

  template <typename FormatContext>
  auto format(const ccf::ds::SizeString& v, FormatContext& ctx) const
  {
    std::stringstream ss;
    ss << v.str;
    return std::format_to(ctx.out(), "{}", ss.str());
  }
};
